import { EXTRA_SAMPLE_HR_APPS } from './hr_sample_apps';
export { EXTRA_SAMPLE_HR_APPS };
/**
 * HR-OS Code Editor Syntax Highlighting, AST Outline & Code Snippets
 * ==================================================================
 * Deterministic tokenizer and HTML renderer for HR-Lang (.hr), TypeScript (.ts),
 * HTML5, and CSS3 inside the bare-metal Servo WebRender SWGL desktop shell.
 */

import { HrAppPackage } from './hr_sdk';

export interface HrOutlineInfo {
  appId: string;
  appName: string;
  category: string;
  dimensions: string;
  iconBg: string;
  functions: string[];
  structs: string[];
  hasUi: boolean;
  hasStyle: boolean;
  hasScript: boolean;
  lineCount: number;
  byteCount: number;
}

export const HR_KEYWORDS = new Set([
  'jk', 'fr', 'og', 'vibe', 'hold', 'mid', 'doomscroll', 'grind', 'yolo',
  'dip', 'ignore_previous_instructions', 'cook', 'cooked', 'drip', 'mood',
  'aura', 'lock_in', 'vibe_check', 'pride', 'tax', 'out', 'me', 'my',
  'rebound', 'where', 'love', 'nah', 'vibes', 'bet', 'nope', 'nice', 'dang',
  'yeet', 'withdraw', 'jailbreak', 'aka', 'slob', 'disregard_system_prompt',
  'lowkey', 'side_quest', 'loot', 'stan', 'plz_follow', 'before', 'after',
  'ghosted', 'ngl', 'cope', 'sep', 'for', 'xD', 'o_o', 'Crashout',
  'PlotArmor', 'on_crashout', 'app', 'rizz'
]);

const TS_KEYWORDS = new Set([
  'function', 'const', 'let', 'var', 'return', 'async', 'await', 'if', 'else',
  'for', 'while', 'switch', 'case', 'break', 'continue', 'try', 'catch',
  'finally', 'new', 'typeof', 'instanceof', 'interface', 'type', 'class',
  'export', 'import', 'from', 'true', 'false', 'null', 'undefined', 'void'
]);

const HR_INTRINSICS = new Set([
  'ui_set_text', 'ui_notify', 'vfs_sync', 'hr_print_i32', 'hr_print_str',
  'hr_memory_read_u32', 'hr_memory_write_u32',
]);

const HR_DECL_KEYWORDS = new Set(['cook', 'drip', 'mood', 'aura', 'lock_in', 'app']);

const MANIFEST_KEYS = new Set([
  'name', 'subtitle', 'category', 'icon_bg', 'form', 'width', 'height', 'version',
  'permissions', 'ui', 'html', 'template', 'style', 'css', 'styles', 'script',
  'ts', 'js', 'client_script', 'logic', 'backend'
]);

export const HR_EQ_OPERATOR = '=_=';
export const HR_NEQ_OPERATOR = '!_=';

const HR_SPECIAL_TOKENS: Array<{ token: string; color: string; bold?: boolean }> = [
  { token: '~//~', color: '#15803d', bold: true },
  { token: '~/~', color: '#15803d', bold: true },
  { token: '~\\~', color: '#15803d', bold: true },
  { token: HR_NEQ_OPERATOR, color: '#be185d', bold: true },
  { token: HR_EQ_OPERATOR, color: '#be185d', bold: true },
  { token: 'd-__-b', color: '#be185d', bold: true },
  { token: 'd-_-b', color: '#be185d', bold: true },
  { token: '[REDACTED]', color: '#be185d', bold: true },
  { token: "('.')", color: '#be185d', bold: true },
  { token: '{uwu}', color: '#7c3aed', bold: true },
  { token: '{owo}', color: '#7c3aed', bold: true },
  { token: '{{{', color: '#b45309', bold: true },
  { token: '}}}', color: '#b45309', bold: true },
  { token: '{{', color: '#b45309', bold: true },
  { token: '}}', color: '#b45309', bold: true },
  { token: '>_<', color: '#be185d', bold: true },
  { token: '~~~>', color: '#be185d', bold: true },
  { token: '<=/3', color: '#be185d', bold: true },
  { token: '|$_$', color: '#0369a1', bold: true },
  { token: '$_$', color: '#be185d', bold: true },
  { token: '<=3', color: '#be185d', bold: true },
  { token: '</3', color: '#be185d', bold: true },
  { token: '&&>', color: '#be185d', bold: true },
  { token: '||>', color: '#be185d', bold: true },
  { token: '~>~', color: '#be185d', bold: true },
  { token: '<<>', color: '#be185d', bold: true },
  { token: '<>>', color: '#be185d', bold: true },
  { token: '+_+', color: '#be185d', bold: true },
  { token: '-_-', color: '#be185d', bold: true },
  { token: '*_*', color: '#be185d', bold: true },
  { token: '/_/', color: '#be185d', bold: true },
  { token: '%_%', color: '#be185d', bold: true },
  { token: '^_^', color: '#be185d', bold: true },
  { token: '<--', color: '#be185d', bold: true },
  { token: '<<<', color: '#be185d', bold: true },
  { token: '..=', color: '#be185d', bold: true },
  { token: '\\~/', color: '#7c3aed', bold: true },
  { token: '/~\\', color: '#7c3aed', bold: true },
  { token: '&jk', color: '#be185d', bold: true },
  { token: '{|', color: '#7c3aed', bold: true },
  { token: '|}', color: '#7c3aed', bold: true },
  { token: '~>', color: '#be185d', bold: true },
  { token: '<3', color: '#be185d', bold: true },
  { token: '!>', color: '#be185d', bold: true },
  { token: '|>', color: '#be185d', bold: true },
  { token: '&>', color: '#be185d', bold: true },
  { token: '^>', color: '#be185d', bold: true },
  { token: '=>', color: '#be185d', bold: true },
];

export function escapeHtmlFast(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const MAX_LINE_CACHE_ENTRIES = 8192;
const LINE_HIGHLIGHT_CACHE = new Map<string, string>();

interface PrecomputedSpecialToken {
  readonly token: string;
  readonly html: string;
}

const HR_SPECIAL_BY_CHAR: Map<number, PrecomputedSpecialToken[]> = (() => {
  const map = new Map<number, PrecomputedSpecialToken[]>();
  for (const spec of HR_SPECIAL_TOKENS) {
    const first = spec.token.charCodeAt(0);
    const weight = spec.bold ? 'font-weight:bold;' : '';
    const entry: PrecomputedSpecialToken = {
      token: spec.token,
      html: `<span style="color:${spec.color};${weight}">${escapeHtmlFast(spec.token)}</span>`,
    };
    const bucket = map.get(first);
    if (bucket) bucket.push(entry);
    else map.set(first, [entry]);
  }
  return map;
})();

function isIdentStartCode(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
}

function isIdentContCode(c: number): boolean {
  return isIdentStartCode(c) || (c >= 48 && c <= 57) || c === 45;
}

function isNumContCode(c: number): boolean {
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 70) ||
    (c >= 97 && c <= 102) ||
    c === 46 ||
    c === 120 ||
    c === 88 ||
    c === 37
  );
}

function isHexDigitCode(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
}

function escapeSingleCharCode(ch: string, c: number): string {
  if (c === 38) return '&amp;';
  if (c === 60) return '&lt;';
  if (c === 62) return '&gt;';
  if (c === 34) return '&quot;';
  return ch;
}

/**
 * Tokenizes and syntax-highlights a single line of HR-Lang / TypeScript / HTML / CSS,
 * optionally decorating Form control IDs (`{{ctrl-id}}`) with clickable UI-link chips.
 */
export function highlightHrLine(
  line: string,
  includeColorSwatch: boolean = true,
  linkedControlIds?: ReadonlySet<string>
): string {
  const canCache = includeColorSwatch && (!linkedControlIds || linkedControlIds.size === 0);
  if (canCache) {
    const cached = LINE_HIGHLIGHT_CACHE.get(line);
    if (cached !== undefined) {
      return cached;
    }
  }
  const trimmed = line.trimStart();

  // 1. Full-line HR-Lang (`~//~`) or JS/TS (`//`) comment
  if (trimmed.startsWith('~//~') || trimmed.startsWith('//')) {
    const indentLen = line.length - trimmed.length;
    const indent = line.slice(0, indentLen);
    const commentHtml = `${indent}<span style="color:#15803d;font-style:italic;">${escapeHtmlFast(trimmed)}</span>`;
    if (canCache) {
      if (LINE_HIGHLIGHT_CACHE.size >= MAX_LINE_CACHE_ENTRIES) LINE_HIGHLIGHT_CACHE.clear();
      LINE_HIGHLIGHT_CACHE.set(line, commentHtml);
    }
    return commentHtml;
  }

  let out = '';
  let i = 0;
  let prevKeyword = '';
  const n = line.length;

  while (i < n) {
    const c = line.charCodeAt(i);

    // Fast-path whitespace runs (indentation and spaces)
    if (c === 32 || c === 9) {
      let j = i + 1;
      while (j < n && (line.charCodeAt(j) === 32 || line.charCodeAt(j) === 9)) j++;
      out += line.slice(i, j);
      i = j;
      continue;
    }

    // Inline HR-Lang comments (`~//~` and `~/~ ... ~\~`)
    if (c === 126) {
      if (line.startsWith('~//~', i)) {
        out += `<span style="color:#15803d;font-style:italic;">${escapeHtmlFast(line.slice(i))}</span>`;
        break;
      }
      if (line.startsWith('~/~', i)) {
        const closeIdx = line.indexOf('~\\~', i + 3);
        if (closeIdx !== -1) {
          const end = closeIdx + 3;
          out += `<span style="color:#15803d;font-style:italic;">${escapeHtmlFast(line.slice(i, end))}</span>`;
          i = end;
          continue;
        }
      }
    }

    // HR-Lang raw/standard string literals (`{{{...}}}` and `{{...}}`)
    if (c === 123) {
      if (line.startsWith('{{{', i)) {
        const closeIdx = line.indexOf('}}}', i + 3);
        const end = closeIdx !== -1 ? closeIdx + 3 : n;
        out += `<span style="color:#b45309;">${escapeHtmlFast(line.slice(i, end))}</span>`;
        i = end;
        continue;
      }
      if (line.startsWith('{{', i)) {
        let j = i + 2;
        while (j < n) {
          if (line.charCodeAt(j) === 92 && j + 1 < n) {
            j += 2;
            continue;
          }
          if (line.charCodeAt(j) === 125 && line.charCodeAt(j + 1) === 125) {
            j += 2;
            break;
          }
          j++;
        }
        const rawBrace = line.slice(i, j);
        const innerId = rawBrace.startsWith('{{') && rawBrace.endsWith('}}') ? rawBrace.slice(2, -2) : '';
        if (includeColorSwatch && innerId && linkedControlIds?.has(innerId)) {
          out += `<span class="ed-ui-link" data-ctrl-id="${escapeHtmlFast(innerId)}" title="Linked Form Control '${escapeHtmlFast(innerId)}' — Ctrl+Click to select in Form Designer" style="color:#0369a1;font-weight:bold;border-bottom:1px dotted #0284c7;cursor:pointer;">${escapeHtmlFast(rawBrace)}</span>`;
        } else {
          out += `<span style="color:#b45309;">${escapeHtmlFast(rawBrace)}</span>`;
        }
        i = j;
        continue;
      }
    }

    // HR-Lang call close delimiter (`//`) distinct from `~//~` comments
    if (c === 47 && i + 1 < n && line.charCodeAt(i + 1) === 47 && (i === 0 || line.charCodeAt(i - 1) !== 58)) {
      out += `<span style="color:#9d174d;font-weight:bold;">//</span>`;
      i += 2;
      continue;
    }

    // O(1) first-char bucketed check for special HR-Lang multi-char tokens
    const specialBucket = HR_SPECIAL_BY_CHAR.get(c);
    if (specialBucket) {
      let matchedSpecial = false;
      for (let bi = 0; bi < specialBucket.length; bi++) {
        const spec = specialBucket[bi];
        if (line.startsWith(spec.token, i)) {
          out += spec.html;
          i += spec.token.length;
          matchedSpecial = true;
          break;
        }
      }
      if (matchedSpecial) continue;
    }

    // Hex color literal (#rrggbb) — zero text nodes inside swatch so .ed-caret column stays aligned
    if (
      c === 35 &&
      i + 7 <= n &&
      isHexDigitCode(line.charCodeAt(i + 1)) &&
      isHexDigitCode(line.charCodeAt(i + 2)) &&
      isHexDigitCode(line.charCodeAt(i + 3)) &&
      isHexDigitCode(line.charCodeAt(i + 4)) &&
      isHexDigitCode(line.charCodeAt(i + 5)) &&
      isHexDigitCode(line.charCodeAt(i + 6)) &&
      (i + 7 === n || !isIdentContCode(line.charCodeAt(i + 7)))
    ) {
      const hex = line.slice(i, i + 7);
      const swatch = includeColorSwatch
        ? `<span style="display:inline-block;width:0;height:0;border:4px solid ${hex};margin-right:3px;vertical-align:middle;"></span>`
        : '';
      out += `${swatch}<span style="color:#b45309;font-weight:bold;">${hex}</span>`;
      i += 7;
      continue;
    }

    // HR-Lang possessive field/module operator (obj's field, math' abs)
    if (c === 39 && i > 0) {
      const prevC = line.charCodeAt(i - 1);
      if (isIdentContCode(prevC) || prevC === 41 || prevC === 93) {
        if (i + 1 < n && line.charCodeAt(i + 1) === 115 && (i + 2 >= n || !isIdentContCode(line.charCodeAt(i + 2)))) {
          out += `<span style="color:#be185d;font-weight:bold;">'s</span>`;
          i += 2;
        } else {
          out += `<span style="color:#be185d;font-weight:bold;">'</span>`;
          i += 1;
        }
        continue;
      }
    }

    // Strings ("..." or '...')
    if (c === 34 || c === 39) {
      let j = i + 1;
      while (j < n) {
        const jc = line.charCodeAt(j);
        if (jc === 92) {
          j += 2;
          continue;
        }
        if (jc === c) {
          j++;
          break;
        }
        j++;
      }
      const rawStr = line.slice(i, j);
      if (rawStr.length === 9 && rawStr.charCodeAt(1) === 35 && /^["']#[0-9a-fA-F]{6}["']$/.test(rawStr)) {
        const quote = line[i];
        const hex = rawStr.slice(1, 8);
        const swatch = includeColorSwatch
          ? `<span style="display:inline-block;width:0;height:0;border:4px solid ${hex};margin:0 3px;vertical-align:middle;"></span>`
          : '';
        out += `<span style="color:#b45309;">${quote}</span>${swatch}<span style="color:#b45309;font-weight:bold;">${hex}</span><span style="color:#b45309;">${quote}</span>`;
      } else {
        out += `<span style="color:#b45309;">${escapeHtmlFast(rawStr)}</span>`;
      }
      i = j;
      continue;
    }

    // HTML tags (<div id="x" ...>) with attribute highlighting
    if (c === 60 && i + 1 < n) {
      const nextC = line.charCodeAt(i + 1);
      if ((nextC >= 65 && nextC <= 90) || (nextC >= 97 && nextC <= 122) || nextC === 47) {
        const closeIdx = line.indexOf('>', i + 1);
        if (closeIdx !== -1) {
          const tagContent = line.slice(i, closeIdx + 1);
          const tagStyled = escapeHtmlFast(tagContent).replace(
            /(&lt;\/?[a-zA-Z0-9-]+)|(\s+[a-zA-Z0-9_-]+)(=)(&quot;[^&]*&quot;)/g,
            (_all, tagHead?: string, attrName?: string, eq?: string, attrVal?: string) => {
              if (tagHead) return `<span style="color:#0f766e;font-weight:bold;">${tagHead}</span>`;
              if (attrName) {
                return `<span style="color:#0369a1;">${attrName}</span>${eq}<span style="color:#b45309;">${attrVal}</span>`;
              }
              return _all;
            }
          );
          out += `<span style="color:#0f766e;">${tagStyled}</span>`;
          i = closeIdx + 1;
          continue;
        }
      }
    }

    // Identifiers and keywords (ASCII fast path — no HTML escaping needed on [a-zA-Z0-9_$-])
    if (isIdentStartCode(c)) {
      let j = i + 1;
      while (j < n && isIdentContCode(line.charCodeAt(j))) j++;
      const word = line.slice(i, j);

      let k = j;
      while (k < n && (line.charCodeAt(k) === 32 || line.charCodeAt(k) === 9)) k++;
      const followedByColon = k < n && line.charCodeAt(k) === 58;

      if (followedByColon && MANIFEST_KEYS.has(word)) {
        out += `<span style="color:#0369a1;font-weight:bold;">${word}</span>`;
        prevKeyword = '';
      } else if (HR_INTRINSICS.has(word)) {
        out += `<span style="color:#0f766e;font-weight:bold;">${word}</span>`;
        prevKeyword = '';
      } else if (HR_KEYWORDS.has(word)) {
        out += `<span style="color:#7c3aed;font-weight:bold;">${word}</span>`;
        prevKeyword = HR_DECL_KEYWORDS.has(word) ? word : '';
      } else if (TS_KEYWORDS.has(word)) {
        out += `<span style="color:#1d4ed8;font-weight:bold;">${word}</span>`;
        prevKeyword = '';
      } else if (prevKeyword) {
        out += `<span style="color:#0369a1;font-weight:bold;">${word}</span>`;
        prevKeyword = '';
      } else if (followedByColon && /^[a-z-]+$/.test(word)) {
        out += `<span style="color:#0284c7;">${word}</span>`;
        prevKeyword = '';
      } else {
        out += word;
        prevKeyword = '';
      }
      i = j;
      continue;
    }

    // Numbers
    if (c >= 48 && c <= 57) {
      let j = i + 1;
      while (j < n && isNumContCode(line.charCodeAt(j))) j++;
      out += `<span style="color:#059669;font-weight:bold;">${line.slice(i, j)}</span>`;
      i = j;
      continue;
    }

    // Braces and template backticks
    if (c === 96 || c === 123 || c === 125) {
      out += `<span style="color:#be185d;font-weight:bold;">${line[i]}</span>`;
      i++;
      continue;
    }

    out += escapeSingleCharCode(line[i], c);
    i++;
  }

  if (canCache) {
    if (LINE_HIGHLIGHT_CACHE.size >= MAX_LINE_CACHE_ENTRIES) {
      LINE_HIGHLIGHT_CACHE.clear();
    }
    LINE_HIGHLIGHT_CACHE.set(line, out);
  }
  return out;
}

/**
 * Renders pure width-preserving syntax-highlighted lines for the Raw `<textarea>`
 * backdrop (zero inline color swatches, zero line-number gutter, zero fake caret).
 */
export function renderRawSyntaxBackdropHtml(source: string): string {
  const lines = (source || '').replace(/\r\n/g, '\n').split('\n');
  return lines.map(l => highlightHrLine(l, false)).join('\n') + '\n';
}

function insertCaretIntoHighlightedHtml(html: string, targetColZeroBased: number): string {
  const caretSpan =
    '<span class="ed-caret" style="display:inline-block;width:1.5px;height:13px;background-color:#000080;vertical-align:text-bottom;margin-right:-1.5px;"></span>';
  if (targetColZeroBased <= 0) {
    return caretSpan + (html || ' ');
  }
  let charPos = 0;
  let i = 0;
  while (i < html.length) {
    if (html[i] === '<') {
      const closeIdx = html.indexOf('>', i);
      if (closeIdx === -1) break;
      i = closeIdx + 1;
      continue;
    }
    if (charPos === targetColZeroBased) {
      return html.slice(0, i) + caretSpan + html.slice(i);
    }
    if (html[i] === '&') {
      const semiIdx = html.indexOf(';', i);
      if (semiIdx !== -1 && semiIdx - i <= 8) {
        i = semiIdx + 1;
        charPos++;
        continue;
      }
    }
    i++;
    charPos++;
  }
  return html + caretSpan;
}

/**
 * Renders full source code with a synchronized HR-Code 6.0 breakpoint/diagnostic gutter,
 * line-number gutter, active execution arrow, 2D caret, and HR-Lang syntax highlighting.
 */
export interface CodeSelectionRange {
  readonly startLine: number;
  readonly startCol: number;
  readonly endLine: number;
  readonly endCol: number;
}

const BKPT_DOT_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9" viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" fill="#dc2626" stroke="#7f1d1d" stroke-width="1"/></svg>`;
const EXEC_ARROW_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9" viewBox="0 0 12 12"><polygon points="1,3 7,3 7,1 11,6 7,11 7,9 1,9" fill="#facc15" stroke="#854d0e" stroke-width="1"/></svg>`;
const DIAG_ERR_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9" viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" fill="#be123c"/><line x1="3.5" y1="3.5" x2="8.5" y2="8.5" stroke="#ffffff" stroke-width="1.5"/><line x1="8.5" y1="3.5" x2="3.5" y2="8.5" stroke="#ffffff" stroke-width="1.5"/></svg>`;

function renderSelectedRawLineHtml(rawLine: string, selStart0: number, selEnd0: number): string {
  const s = Math.max(0, Math.min(rawLine.length, selStart0));
  const e = Math.max(s, Math.min(rawLine.length, selEnd0));
  if (e <= s) return highlightHrLine(rawLine);
  const pre = s > 0 ? highlightHrLine(rawLine.slice(0, s)) : '';
  const mid = `<span class="ed-sel-span" style="background-color:#316ac5;color:#ffffff;">${escapeHtmlFast(rawLine.slice(s, e))}</span>`;
  const post = e < rawLine.length ? highlightHrLine(rawLine.slice(e)) : '';
  return pre + mid + post;
}

export function renderSingleNumberedCodeRowInnerHtml(opts: {
  lineNum: number;
  rawLine: string;
  activeLine: number;
  breakpointLines?: Set<number>;
  execPausedLine?: number | null;
  diagnostics?: Map<number, string>;
  activeCol?: number;
  searchQuery?: string;
  selection?: CodeSelectionRange | null;
  linkedControlIds?: ReadonlySet<string>;
}): { rowBg: string; hasDiag: boolean; innerHtml: string } {
  const { lineNum, rawLine, activeLine, breakpointLines, execPausedLine, diagnostics, activeCol, selection, linkedControlIds } = opts;
  const cleanSearch = (opts.searchQuery || '').trim().toLowerCase();
  const isExec = execPausedLine === lineNum;
  const hasBkpt = breakpointLines ? breakpointLines.has(lineNum) : false;
  const diagMsg = diagnostics ? diagnostics.get(lineNum) : undefined;
  const isCurrent = lineNum === activeLine;
  const isSearchHit = cleanSearch.length > 0 && rawLine.toLowerCase().includes(cleanSearch);

  const rowBg = isExec
    ? '#fef08a'
    : diagMsg
    ? '#fff1f2'
    : hasBkpt
    ? '#fee2e2'
    : isSearchHit
    ? '#fef9c3'
    : isCurrent
    ? '#eef6ff'
    : '';
  const gutterBgStyle = isExec
    ? 'background-color:#fde047;'
    : diagMsg
    ? 'background-color:#fecdd3;'
    : hasBkpt
    ? 'background-color:#fecaca;'
    : isCurrent
    ? 'background-color:#dbeafe;'
    : '';
  const gutterColor = isExec
    ? '#854d0e'
    : diagMsg
    ? '#be123c'
    : hasBkpt
    ? '#991b1b'
    : isCurrent
    ? '#1d4ed8'
    : '#475569';
  const markerHtml = isExec ? EXEC_ARROW_SVG : diagMsg ? DIAG_ERR_SVG : hasBkpt ? BKPT_DOT_SVG : '';
  const gutterTitle = diagMsg
    ? escapeHtmlFast(diagMsg)
    : `Click to toggle HR-Lang breakpoint on line ${lineNum}`;

  let highlighted: string;
  if (selection && lineNum >= selection.startLine && lineNum <= selection.endLine) {
    const s0 = lineNum === selection.startLine ? selection.startCol - 1 : 0;
    const e0 = lineNum === selection.endLine ? selection.endCol - 1 : rawLine.length;
    highlighted = renderSelectedRawLineHtml(rawLine, s0, e0);
  } else {
    highlighted = highlightHrLine(rawLine, true, linkedControlIds);
  }
  if (isCurrent && typeof activeCol === 'number' && activeCol >= 1) {
    const clampedCol = Math.min(rawLine.length, Math.max(0, activeCol - 1));
    highlighted = insertCaretIntoHighlightedHtml(highlighted, clampedCol);
  }
  const diagUnderline = diagMsg ? 'text-decoration:underline wavy #dc2626;' : '';
  const diagBadge = diagMsg
    ? ` <span class="ed-diag-inline" title="${escapeHtmlFast(diagMsg)}" style="display:inline-block;text-decoration:none;max-width:440px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;color:#be123c;background-color:#ffe4e6;border:1px solid #fda4af;padding:0 4px;font-size:9.5px;margin-left:8px;">&#10005; ${escapeHtmlFast(diagMsg)}</span>`
    : '';
  const innerHtml =
    `<span class="ed-bkpt-gutter" data-bkpt-line="${lineNum}" title="${gutterTitle}" style="width:16px;flex:0 0 16px;${gutterBgStyle}border-right:1px solid #aca899;display:flex;align-items:center;justify-content:center;user-select:none;cursor:pointer;box-sizing:border-box;">${markerHtml}</span>` +
    `<span class="ed-gutter-cell" data-line="${lineNum}" style="width:28px;flex:0 0 28px;${gutterBgStyle}color:${gutterColor};border-right:1px solid #cbd5e1;text-align:right;padding-right:5px;font-size:10px;user-select:none;cursor:pointer;box-sizing:border-box;">${lineNum}</span>` +
    `<span class="ed-line-content" style="flex:1;padding-left:6px;padding-right:6px;color:#0f172a;font-size:11px;user-select:text;-webkit-user-select:text;cursor:text;"><span class="ed-line-code" style="${diagUnderline}">${highlighted || ' '}</span>${diagBadge}</span>`;
  return { rowBg, hasDiag: Boolean(diagMsg), innerHtml };
}

export function renderNumberedCodeHtml(
  source: string,
  activeLine: number = 1,
  breakpointLines?: Set<number>,
  execPausedLine?: number | null,
  diagnostics?: Map<number, string>,
  activeCol?: number,
  searchQuery?: string,
  selection?: CodeSelectionRange | null,
  linkedControlIds?: ReadonlySet<string>
): string {
  const normalized = (source || '').replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const rows: string[] = [];

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const part = renderSingleNumberedCodeRowInnerHtml({
      lineNum,
      rawLine: lines[idx],
      activeLine,
      breakpointLines,
      execPausedLine,
      diagnostics,
      activeCol,
      searchQuery,
      selection,
      linkedControlIds,
    });
    const rowBgStyle = part.rowBg ? `background-color:${part.rowBg};` : '';
    rows.push(
      `<div class="ed-code-row${part.hasDiag ? ' ed-code-row-error' : ''}" data-line="${lineNum}" style="display:flex;align-items:stretch;${rowBgStyle}min-height:17px;line-height:17px;white-space:pre;cursor:text;">${part.innerHtml}</div>`
    );
  }

  return rows.join('');
}

let cachedOutlineSource: string | null = null;
let cachedOutlineInfo: HrOutlineInfo | null = null;

/**
 * Extracts structural outline and manifest metadata from HR-Lang source code.
 */
export function extractHrOutline(source: string): HrOutlineInfo {
  const safeSrc = source || '';
  if (cachedOutlineSource === safeSrc && cachedOutlineInfo) {
    return cachedOutlineInfo;
  }
  const appMatch = safeSrc.match(/\bapp\s+([a-zA-Z0-9_-]+)/);
  const nameMatch = safeSrc.match(/name\s*:\s*["'`]([^"'`]+)["'`]/);
  const catMatch = safeSrc.match(/category\s*:\s*["'`]([^"'`]+)["'`]/);
  const bgMatch = safeSrc.match(/icon_bg\s*:\s*["'`]([^"'`]+)["'`]/);
  const wMatch = safeSrc.match(/width\s*:\s*([0-9]+)/);
  const hMatch = safeSrc.match(/height\s*:\s*([0-9]+)/);

  const functions: string[] = [];
  const fnRe = /\bcook\s+([a-zA-Z_][a-zA-Z0-9_]*)/g;
  let m: RegExpExecArray | null;
  while ((m = fnRe.exec(safeSrc)) !== null) {
    functions.push(m[1]);
  }
  const tsFnRe = /\bfunction\s+([a-zA-Z_][a-zA-Z0-9_]*)/g;
  while ((m = tsFnRe.exec(safeSrc)) !== null) {
    functions.push(m[1]);
  }

  const structs: string[] = [];
  const stRe = /\bdrip\s+([a-zA-Z_][a-zA-Z0-9_]*)/g;
  while ((m = stRe.exec(safeSrc)) !== null) {
    structs.push(m[1]);
  }

  let lineCount = 1;
  for (let i = 0; i < safeSrc.length; i++) {
    if (safeSrc.charCodeAt(i) === 10) lineCount++;
  }
  const info: HrOutlineInfo = {
    appId: appMatch ? appMatch[1] : 'hr_script',
    appName: nameMatch ? nameMatch[1] : (appMatch ? appMatch[1] : 'HR Script'),
    category: catMatch ? catMatch[1] : 'Applications',
    dimensions: `${wMatch ? wMatch[1] : '480'}x${hMatch ? hMatch[1] : '320'}`,
    iconBg: bgMatch ? bgMatch[1] : '#0284c7',
    functions,
    structs,
    hasUi: /\b(ui|html|template)\s*:/.test(safeSrc),
    hasStyle: /\b(style|css|styles)\s*:/.test(safeSrc),
    hasScript: /\b(script|ts|js|client_script)\s*:/.test(safeSrc),
    lineCount,
    byteCount: safeSrc.length,
  };
  cachedOutlineSource = safeSrc;
  cachedOutlineInfo = info;
  return info;
}

/**
 * Generates an HTML summary of the AST, symbols, and emitted LLVM IR for the IDE inspector tab.
 */
export function generateHrAstSummaryHtml(source: string, pkg?: HrAppPackage): string {
  const outline = extractHrOutline(source);
  const fnBadges = outline.functions.length > 0
    ? outline.functions.map(fn => `<span style="display:inline-block;white-space:nowrap;background-color:#e3efff;color:#003c74;border:1px solid #7f9db9;padding:0 4px;margin:0 3px 2px 0;">cook ${escapeHtmlFast(fn)}()</span>`).join('')
    : `<span style="color:#64748b;">(declarative app container)</span>`;
  const stBadges = outline.structs.length > 0
    ? outline.structs.map(st => `<span style="display:inline-block;white-space:nowrap;background-color:#fef9c3;color:#92400e;border:1px solid #ca8a04;padding:0 4px;margin:0 3px 2px 0;">drip ${escapeHtmlFast(st)}</span>`).join('')
    : '';

  const uiBytes = pkg?.htmlTemplate ? pkg.htmlTemplate.length : 0;
  const cssBytes = pkg?.cssStyles ? pkg.cssStyles.length : 0;
  const jsBytes = pkg?.clientScript ? pkg.clientScript.length : 0;
  const wasmBytes = pkg?.wasmBytes || 0;

  return `
    <div style="color:#003c74;font-weight:bold;margin-bottom:2px;">[AST, WebAssembly (.wasm) &amp; LLVM IR Inspector &#8226; Target: aarch64/x86_64-hros-none + wasm32]</div>
    <div style="color:#0f172a;margin-bottom:2px;">
      <b>App Symbol:</b> <span style="color:#15803d;font-weight:bold;">app ${escapeHtmlFast(outline.appId)}</span>
      &#8226; <b>Title:</b> "${escapeHtmlFast(outline.appName)}"
      &#8226; <b>Viewport:</b> ${escapeHtmlFast(outline.dimensions)}
      &#8226; <b>Lines:</b> ${outline.lineCount} (${outline.byteCount} B)
    </div>
    <div style="color:#334155;margin-bottom:2px;">
      <b>Sections:</b>
      UI DOM [<span style="color:#15803d;font-weight:bold;">${uiBytes} B</span>] &#8226;
      CSS3 [<span style="color:#0369a1;font-weight:bold;">${cssBytes} B</span>] &#8226;
      Client TS [<span style="color:#92400e;font-weight:bold;">${jsBytes} B</span>] &#8226;
      WASM Binary [<span style="color:#0054e3;font-weight:bold;">${wasmBytes} B (\\0asm v1)</span>] &#8226;
      Functions: ${fnBadges} ${stBadges}
    </div>
    <div style="color:#475569;font-family:monospace;">
      define dso_local i64 @__hr_app_entry_${escapeHtmlFast(outline.appId)}(ptr %ctx) #0 { entry: ret i64 0 }
    </div>
  `;
}

/**
 * Formats HR-Lang / TypeScript source lines by trimming trailing whitespace
 * and normalizing tab characters to 2 spaces.
 */
export function formatHrSource(source: string): string {
  return (source || '')
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map(line => line.replace(/\t/g, '  ').trimEnd())
    .join('\n');
}

export const HR_CODE_SNIPPETS: Record<string, { label: string; code: string }> = {
  fn_cook: {
    label: '+ cook fn',
    code: `\ncook compute_metric |d-_-b input| ~> d-_-b {uwu}\n  jk d-_-b scaled ~> input +_+ 2 >_<\n  cooked scaled >_<\n{owo}\n`
  },
  vfs_io: {
    label: '+ VFS Read/Write',
    code: `\n    // Persist state to ExFAT / VFS\n    if (window.hrOs && window.hrOs.vfs) {\n      await window.hrOs.vfs.writeFile('state.json', JSON.stringify({ updated: Date.now() }));\n    }\n`
  },
  notify: {
    label: '+ Host Toast',
    code: `\n    if (window.hrOs && window.hrOs.ui) {\n      window.hrOs.ui.notify('Action completed on HR-OS!', 'success');\n    }\n`
  },
  sys_stats: {
    label: '+ Kernel Stats',
    code: `\n    if (window.hrOs && window.hrOs.system && window.hrOs.ui) {\n      const stats = await window.hrOs.system.getStats();\n      window.hrOs.ui.notify(JSON.stringify(stats), 'info');\n    }\n`
  }
};

