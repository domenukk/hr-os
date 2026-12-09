/**
 * HR-OS Ground-Up Text Selection Engine (Mouse, Touch & Keyboard)
 * ================================================================
 * Provides reliable text selection across bare-metal Servo SWGL and standard browsers:
 * - Single-pointer drag selection inside `<input>` and `<textarea>` with accurate caret hit-testing
 * - Double-click / double-tap word selection & triple-click line/paragraph selection
 * - Keyboard selection: `Shift+ArrowLeft/Right`, `Ctrl+Shift+ArrowLeft/Right`, `Shift+Home/End`, `Ctrl+A`
 * - Draggable Cobalt teardrop start/end touch handles + SWGL-visible highlight overlay on `<input>`
 * - Opaque Cobalt `<mark class="hros-text-sel">` highlights for read-only web pages & terminal output
 * - Floating compact Cobalt Cut / Copy / Paste / All action pill above active selections
 */

import { ClipboardManager } from './clipboard';
import { applySolidSurface, bgrSolidPngDataUri } from './surface';
import { escapeHtml } from './types';

const SEL_STYLE_ID = 'hros-text-selection-css';
const SEL_TOOLBAR_ID = 'hros-selection-toolbar';
const SEL_OVERLAY_ID = 'hros-input-sel-overlay';
const SEL_HANDLE_START_ID = 'hros-sel-handle-start';
const SEL_HANDLE_END_ID = 'hros-sel-handle-end';
const SEL_MARK_CLASS = 'hros-text-sel';
const SEL_BLOCK_CLASS = 'hros-block-sel';

const MULTI_TAP_WINDOW_MS = 400;
const MULTI_TAP_MAX_DIST_PX = 14;
const SKIP_PROSE_WINDOW_IDS: ReadonlySet<string> = new Set(['win-app-minesweeper', 'win-app-paint']);
const NON_TEXT_TYPES: ReadonlySet<string> = new Set([
  'button',
  'checkbox',
  'color',
  'file',
  'hidden',
  'image',
  'radio',
  'range',
  'reset',
  'submit',
]);

let activePageSelectedText = '';
let activeField: HTMLInputElement | HTMLTextAreaElement | null = null;
let fieldAnchorIdx = 0;
let fieldFocusIdx = 0;
let draggingField: HTMLInputElement | HTMLTextAreaElement | null = null;
let draggingHandle: 'start' | 'end' | null = null;
let lastClickTimeMs = 0;
let lastClickX = 0;
let lastClickY = 0;
let lastClickTarget: EventTarget | null = null;
let clickStreak = 0;
let measureCtx: CanvasRenderingContext2D | null = null;

export function getActiveSelectedText(): string {
  if (typeof document !== 'undefined') {
    const el = activeField || (document.activeElement as HTMLElement | null);
    if (el && isSelectableTextField(el)) {
      const s = typeof el.selectionStart === 'number' ? el.selectionStart : 0;
      const e = typeof el.selectionEnd === 'number' ? el.selectionEnd : 0;
      if (e > s) {
        return (el.value || '').slice(s, e);
      }
    }
  }
  if (activePageSelectedText.length > 0) {
    return activePageSelectedText;
  }
  if (typeof window !== 'undefined' && typeof window.getSelection === 'function') {
    return window.getSelection()?.toString() || '';
  }
  return '';
}

function isSelectableTextField(el: EventTarget | null): el is HTMLInputElement | HTMLTextAreaElement {
  if (!el || typeof el !== 'object') return false;
  const node = el as HTMLElement;
  const tag = typeof node.tagName === 'string' ? node.tagName.toUpperCase() : '';
  if (tag === 'TEXTAREA') return true;
  if (tag === 'INPUT') {
    const t = String((node as HTMLInputElement).type || 'text').toLowerCase();
    return !NON_TEXT_TYPES.has(t);
  }
  return false;
}

function isWordChar(ch: string): boolean {
  return /[A-Za-z0-9_.\-/:]/.test(ch);
}

function isStrictWordChar(ch: string): boolean {
  return /[A-Za-z0-9_]/.test(ch);
}

export function findWordBounds(text: string, offset: number): { start: number; end: number } {
  if (!text) return { start: 0, end: 0 };
  let clamped = Math.max(0, Math.min(offset, text.length - 1));
  if (/\s/.test(text[clamped])) {
    let left = clamped - 1;
    let right = clamped + 1;
    while (left >= 0 || right < text.length) {
      if (left >= 0 && !/\s/.test(text[left])) {
        clamped = left;
        break;
      }
      if (right < text.length && !/\s/.test(text[right])) {
        clamped = right;
        break;
      }
      left -= 1;
      right += 1;
    }
  }
  if (/\s/.test(text[clamped])) {
    return { start: 0, end: 0 };
  }
  const targetWord = isStrictWordChar(text[clamped]);
  const pred = targetWord ? isStrictWordChar : (c: string) => !isStrictWordChar(c) && !/\s/.test(c);
  let s = clamped;
  let e = clamped + 1;
  while (s > 0 && pred(text[s - 1])) s -= 1;
  while (e < text.length && pred(text[e])) e += 1;
  return { start: s, end: e };
}

function findPrevWordOffset(text: string, from: number): number {
  let pos = Math.max(0, Math.min(from, text.length));
  while (pos > 0 && !isWordChar(text[pos - 1])) pos -= 1;
  while (pos > 0 && isStrictWordChar(text[pos - 1])) pos -= 1;
  return pos;
}

function findNextWordOffset(text: string, from: number): number {
  let pos = Math.max(0, Math.min(from, text.length));
  while (pos < text.length && isStrictWordChar(text[pos])) pos += 1;
  while (pos < text.length && !isWordChar(text[pos])) pos += 1;
  return pos;
}

function measureTextWidthPx(sample: string, fontCss: string): number {
  if (!sample) return 0;
  if (!measureCtx && typeof document !== 'undefined' && typeof document.createElement === 'function') {
    const cvs = document.createElement('canvas');
    if (cvs && typeof cvs.getContext === 'function') {
      measureCtx = cvs.getContext('2d');
    }
  }
  if (measureCtx) {
    measureCtx.font = fontCss;
    return measureCtx.measureText(sample).width;
  }
  return sample.length * 6.6;
}

function fieldFontCss(field: HTMLInputElement | HTMLTextAreaElement): string {
  const size = field.style?.fontSize || '11px';
  const fam = field.style?.fontFamily || "'DejaVu Sans', sans-serif";
  return `${size} ${fam}`;
}

function caretIndexWithinSegment(segment: string, relX: number, font: string): number {
  if (!segment || relX <= 0) return 0;
  let lo = 0;
  let hi = segment.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const w = measureTextWidthPx(segment.slice(0, mid + 1), font);
    if (w < relX) lo = mid + 1;
    else hi = mid;
  }
  if (lo > 0) {
    const prevW = measureTextWidthPx(segment.slice(0, lo - 1), font);
    const curW = measureTextWidthPx(segment.slice(0, lo), font);
    if (relX - prevW < curW - relX) return lo - 1;
  }
  return Math.min(segment.length, lo);
}

function caretIndexFromClientX(
  field: HTMLInputElement | HTMLTextAreaElement,
  clientX: number,
  clientY?: number
): number {
  const val = field.value || '';
  if (!val || typeof field.getBoundingClientRect !== 'function') return 0;
  const rect = field.getBoundingClientRect();
  const padLeft = parseFloat(field.style?.paddingLeft || '2') || 2;
  const relX = clientX - rect.left - padLeft + (field.scrollLeft || 0);
  const font = fieldFontCss(field);
  if (field.tagName === 'TEXTAREA' && typeof clientY === 'number' && val.includes('\n')) {
    const padTop = parseFloat(field.style?.paddingTop || '6') || 6;
    const fontPx = parseFloat(field.style?.fontSize || '11.5') || 11.5;
    const rawLh = field.style?.lineHeight || '';
    const lineHeightPx = rawLh.endsWith('px')
      ? (parseFloat(rawLh) || fontPx * 1.4)
      : (parseFloat(rawLh) ? fontPx * parseFloat(rawLh) : fontPx * 1.4);
    const relY = clientY - rect.top - padTop + (field.scrollTop || 0);
    const lines = val.split('\n');
    const targetLineIdx = Math.max(0, Math.min(lines.length - 1, Math.floor(Math.max(0, relY) / Math.max(10, lineHeightPx))));
    let lineStart = 0;
    for (let i = 0; i < targetLineIdx; i++) {
      lineStart += lines[i].length + 1;
    }
    return lineStart + caretIndexWithinSegment(lines[targetLineIdx] || '', relX, font);
  }
  return caretIndexWithinSegment(val, relX, font);
}

function ensureSelectionStyles(): void {
  if (typeof document === 'undefined' || !document.head || document.getElementById(SEL_STYLE_ID)) {
    return;
  }
  const blueUri = bgrSolidPngDataUri('#316ac5');
  const blueBg = blueUri ? `background-image:url("${blueUri}");background-repeat:repeat;` : '';
  const style = document.createElement('style');
  style.id = SEL_STYLE_ID;
  style.textContent =
    `::selection{background-color:#316ac5;color:#ffffff;}` +
    `.${SEL_MARK_CLASS}{background-color:#316ac5;${blueBg}color:#ffffff;padding:0;margin:0;border-radius:1px;}` +
    `.${SEL_BLOCK_CLASS}{background-color:#316ac5;${blueBg}color:#ffffff;border-radius:2px;}` +
    `.${SEL_BLOCK_CLASS} *{color:#ffffff;}` +
    `#${SEL_TOOLBAR_ID}{position:fixed;display:flex;align-items:center;gap:1px;padding:2px;` +
    `background-color:#eef4fc;border:1px solid #245edb;border-radius:4px;z-index:1000004;` +
    `font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;box-sizing:border-box;}` +
    `#${SEL_TOOLBAR_ID} .sel-pill-btn{border:1px solid transparent;background:transparent;color:#0f2b5b;` +
    `padding:3px 8px;font-size:11px;font-family:DejaVu Sans,sans-serif;cursor:pointer;border-radius:2px;font-weight:bold;}` +
    `#${SEL_TOOLBAR_ID} .sel-pill-btn:hover{background-color:#316ac5;color:#ffffff;}` +
    `#${SEL_TOOLBAR_ID} .sel-pill-sep{width:1px;height:14px;background-color:#b8cbe6;margin:0 1px;}` +
    `.hros-sel-handle{position:fixed;width:14px;height:16px;z-index:1000003;cursor:ew-resize;` +
    `background-color:#245edb;border:1px solid #ffffff;border-radius:2px 2px 7px 7px;box-sizing:border-box;}`;
  document.head.appendChild(style);
}

let caretHiddenField: HTMLInputElement | HTMLTextAreaElement | null = null;

export function clearVisualSelectionChrome(): void {
  if (caretHiddenField && caretHiddenField.style) {
    caretHiddenField.style.caretColor = '';
    caretHiddenField = null;
  }
  if (typeof document === 'undefined' || typeof document.getElementById !== 'function') return;
  document.getElementById(SEL_TOOLBAR_ID)?.remove();
  document.getElementById(SEL_OVERLAY_ID)?.remove();
  document.getElementById(SEL_HANDLE_START_ID)?.remove();
  document.getElementById(SEL_HANDLE_END_ID)?.remove();
}

export function clearPageSelectionMarks(): void {
  activePageSelectedText = '';
  if (typeof document === 'undefined' || typeof document.querySelectorAll !== 'function') return;
  document.querySelectorAll(`.${SEL_BLOCK_CLASS}`).forEach(blockNode => {
    const el = blockNode as HTMLElement;
    el.classList?.remove(SEL_BLOCK_CLASS);
    if (el.style) {
      el.style.backgroundColor = '';
      el.style.backgroundImage = '';
      el.style.backgroundRepeat = '';
      el.style.color = '';
    }
  });
  document.querySelectorAll(`mark.${SEL_MARK_CLASS}`).forEach(markNode => {
    const parent = markNode.parentNode;
    if (!parent) return;
    parent.replaceChild(document.createTextNode(markNode.textContent || ''), markNode);
    if (typeof (parent as HTMLElement).normalize === 'function') {
      (parent as HTMLElement).normalize();
    }
  });
}

function showFloatingSelectionBar(anchorLeft: number, anchorTop: number, anchorRight: number, field: HTMLInputElement | HTMLTextAreaElement | null): void {
  if (typeof document === 'undefined' || !document.body) return;
  document.getElementById(SEL_TOOLBAR_ID)?.remove();

  const bar = document.createElement('div');
  bar.id = SEL_TOOLBAR_ID;
  applySolidSurface(bar, '#eef4fc');

  const buttons: Array<{ label: string; run: () => void }> = [];
  if (field && !field.readOnly && !field.disabled) {
    buttons.push({
      label: 'Cut',
      run: () => {
        const sel = getActiveSelectedText();
        if (!sel) return;
        ClipboardManager.setText(sel);
        const s = field.selectionStart ?? 0;
        const e = field.selectionEnd ?? s;
        field.value = field.value.slice(0, s) + field.value.slice(e);
        applyFieldSelection(field, s, s, false);
        field.dispatchEvent?.(new Event('input', { bubbles: true }));
      },
    });
  }
  buttons.push({
    label: 'Copy',
    run: () => {
      const sel = getActiveSelectedText();
      if (sel) ClipboardManager.setText(sel);
      clearVisualSelectionChrome();
    },
  });
  if (field && !field.readOnly && !field.disabled) {
    buttons.push({
      label: 'Paste',
      run: () => {
        const pasteText = (txt: string) => {
          if (!txt) return;
          const s = field.selectionStart ?? field.value.length;
          const e = field.selectionEnd ?? s;
          field.value = field.value.slice(0, s) + txt + field.value.slice(e);
          applyFieldSelection(field, s + txt.length, s + txt.length, false);
          field.dispatchEvent?.(new Event('input', { bubbles: true }));
        };
        const cur = ClipboardManager.getText();
        if (cur) pasteText(cur);
        else ClipboardManager.syncFromHostAsync().then(pasteText).catch(err => {
          console.debug('[TextSelection] Paste sync skipped:', err);
        });
      },
    });
  }
  buttons.push({
    label: 'All',
    run: () => {
      if (field) {
        applyFieldSelection(field, 0, (field.value || '').length, true);
      } else {
        const mark = (document.querySelector(`mark.${SEL_MARK_CLASS}`) || document.querySelector(`.${SEL_BLOCK_CLASS}`)) as HTMLElement | null;
        const scope = mark?.closest('.browser-page-body, .window-body') as HTMLElement | null;
        if (scope) highlightBlockElementText(scope);
      }
    },
  });

  buttons.forEach((btnDef, idx) => {
    if (idx > 0) {
      const sep = document.createElement('span');
      sep.className = 'sel-pill-sep';
      bar.appendChild(sep);
    }
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'sel-pill-btn';
    b.textContent = btnDef.label;
    b.onmousedown = ev => {
      ev.preventDefault();
      ev.stopPropagation();
    };
    b.onclick = ev => {
      ev.preventDefault();
      ev.stopPropagation();
      btnDef.run();
    };
    bar.appendChild(b);
  });

  const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const estW = buttons.length * 48 + 12;
  const centerX = (anchorLeft + anchorRight) * 0.5;
  const left = Math.max(6, Math.min(Math.round(centerX - estW * 0.5), vw - estW - 6));
  const top = anchorTop >= 36 ? Math.round(anchorTop - 30) : Math.round(anchorTop + 26);
  bar.style.left = `${left}px`;
  bar.style.top = `${top}px`;
  document.body.appendChild(bar);
}

function renderInputSelectionOverlayAndHandles(field: HTMLInputElement | HTMLTextAreaElement, start: number, end: number): void {
  clearVisualSelectionChrome();
  if (typeof document === 'undefined' || !document.body || typeof field.getBoundingClientRect !== 'function') return;
  if (end <= start) return;
  const rect = field.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return;

  if (field.tagName.toUpperCase() === 'INPUT') {
    if (field.style) {
      field.style.caretColor = 'transparent';
      caretHiddenField = field;
    }
    const val = field.value || '';
    const font = fieldFontCss(field);
    const padLeft = parseFloat(field.style?.paddingLeft || '2') || 2;
    const xStart = rect.left + padLeft + measureTextWidthPx(val.slice(0, start), font) - (field.scrollLeft || 0);
    const xEnd = rect.left + padLeft + measureTextWidthPx(val.slice(0, end), font) - (field.scrollLeft || 0);
    const cLeft = Math.max(rect.left + 1, Math.min(xStart, rect.right - 2));
    const cRight = Math.max(cLeft + 3, Math.min(xEnd, rect.right - 1));

    const overlay = document.createElement('div');
    overlay.id = SEL_OVERLAY_ID;
    overlay.style.cssText =
      `position:fixed;left:${Math.round(cLeft)}px;top:${Math.round(rect.top + 1)}px;` +
      `width:${Math.max(4, Math.round(cRight - cLeft))}px;height:${Math.max(12, Math.round(rect.height - 2))}px;` +
      'background-color:#316ac5;color:#ffffff;pointer-events:none;z-index:1000002;overflow:hidden;' +
      `white-space:pre;display:flex;align-items:center;font:${font};box-sizing:border-box;`;
    applySolidSurface(overlay, '#316ac5');
    overlay.textContent = val.slice(start, end);
    document.body.appendChild(overlay);

    const makeHandle = (id: string, kind: 'start' | 'end', hx: number) => {
      const h = document.createElement('div');
      h.id = id;
      h.className = 'hros-sel-handle';
      h.style.left = `${Math.round(hx - 7)}px`;
      h.style.top = `${Math.round(rect.bottom + 1)}px`;
      applySolidSurface(h, '#245edb');
      h.onmousedown = ev => {
        ev.preventDefault();
        ev.stopPropagation();
        activeField = field;
        draggingHandle = kind;
      };
      document.body.appendChild(h);
    };
    makeHandle(SEL_HANDLE_START_ID, 'start', cLeft);
    makeHandle(SEL_HANDLE_END_ID, 'end', cRight);
    showFloatingSelectionBar(cLeft, rect.top, cRight, field);
  } else {
    showFloatingSelectionBar(rect.left, rect.top, rect.right, field);
  }
}

function applyFieldSelection(field: HTMLInputElement | HTMLTextAreaElement, anchor: number, focus: number, showChrome: boolean): void {
  const len = (field.value || '').length;
  fieldAnchorIdx = Math.max(0, Math.min(anchor, len));
  fieldFocusIdx = Math.max(0, Math.min(focus, len));
  const lo = Math.min(fieldAnchorIdx, fieldFocusIdx);
  const hi = Math.max(fieldAnchorIdx, fieldFocusIdx);
  activeField = field;
  if (typeof field.setSelectionRange === 'function') {
    field.setSelectionRange(lo, hi, fieldFocusIdx < fieldAnchorIdx ? 'backward' : 'forward');
  } else {
    field.selectionStart = lo;
    field.selectionEnd = hi;
  }
  if (showChrome && hi > lo) {
    renderInputSelectionOverlayAndHandles(field, lo, hi);
  } else {
    clearVisualSelectionChrome();
  }
}

export function selectFieldRange(
  field: HTMLInputElement | HTMLTextAreaElement,
  anchor: number,
  focus: number,
  showChrome: boolean
): void {
  applyFieldSelection(field, anchor, focus, showChrome);
}

export function highlightBlockElementText(el: HTMLElement): void {
  clearPageSelectionMarks();
  clearVisualSelectionChrome();
  const raw = (el.textContent || '').trim();
  if (!raw) return;
  activePageSelectedText = raw;
  const tag = typeof el.tagName === 'string' ? el.tagName.toUpperCase() : '';
  const blockChildren = typeof el.querySelectorAll === 'function' && (tag === 'DIV' || tag === 'SECTION' || tag === 'ARTICLE' || tag === 'MAIN')
    ? Array.from(el.querySelectorAll('p, h1, h2, h3, h4, li, pre, td'))
    : [];
  const targets: HTMLElement[] = blockChildren.length > 0
    ? (blockChildren.filter(n => (n.textContent || '').trim().length > 0) as HTMLElement[])
    : [el];
  for (const blk of targets) {
    if (blk.classList && typeof blk.classList.add === 'function') {
      blk.classList.add(SEL_BLOCK_CLASS);
    }
    applySolidSurface(blk, '#316ac5');
    if (blk.style) {
      blk.style.color = '#ffffff';
    }
  }
  if (typeof el.getBoundingClientRect === 'function') {
    const r = el.getBoundingClientRect();
    showFloatingSelectionBar(r.left, r.top, r.right, null);
  }
}

interface ProseWordToken {
  node: Text;
  start: number;
  end: number;
}

function collectProseTextNodes(root: HTMLElement): Text[] {
  const out: Text[] = [];
  if (typeof document.createTreeWalker === 'function') {
    const walker = document.createTreeWalker(root, 4);
    let cur = walker.nextNode();
    while (cur) {
      if ((cur.textContent || '').trim().length > 0) {
        out.push(cur as Text);
      }
      cur = walker.nextNode();
    }
    return out;
  }
  root.childNodes.forEach(node => {
    if (node.nodeType === 3 && (node.textContent || '').trim().length > 0) {
      out.push(node as Text);
    }
  });
  return out;
}

function readTokenRects(range: Range, tok: ProseWordToken): DOMRect[] {
  range.setStart(tok.node, tok.start);
  range.setEnd(tok.node, tok.end);
  const rectList = typeof range.getClientRects === 'function' ? range.getClientRects() : null;
  const rects: DOMRect[] = [];
  if (rectList && rectList.length > 0) {
    for (let i = 0; i < rectList.length; i += 1) {
      const r = rectList[i];
      if (r && (r.width > 0 || r.height > 0)) {
        rects.push(r);
      }
    }
  } else if (typeof range.getBoundingClientRect === 'function') {
    const r = range.getBoundingClientRect();
    if (r && (r.width > 0 || r.height > 0)) {
      rects.push(r);
    }
  }
  return rects;
}

function hitTestProseTokenViaRange(
  tokens: ProseWordToken[],
  clientX: number,
  clientY: number
): ProseWordToken | null {
  if (typeof document.createRange !== 'function' || tokens.length === 0) {
    return null;
  }
  const range = document.createRange();
  if (tokens.length >= 2 && tokens[0].node === tokens[tokens.length - 1].node) {
    const firstRects = readTokenRects(range, tokens[0]);
    const lastRects = readTokenRects(range, tokens[tokens.length - 1]);
    if (firstRects.length === 0 || lastRects.length === 0) {
      return null;
    }
    const fr = firstRects[0];
    const lr = lastRects[0];
    if (
      Math.abs(fr.left - lr.left) < 1 &&
      Math.abs(fr.right - lr.right) < 1 &&
      Math.abs(fr.top - lr.top) < 1
    ) {
      return null;
    }
  }
  let best: ProseWordToken | null = null;
  let bestScore = Number.POSITIVE_INFINITY;
  for (const tok of tokens) {
    const rects = readTokenRects(range, tok);
    for (const r of rects) {
      const dx = clientX < r.left ? r.left - clientX : clientX > r.right ? clientX - r.right : 0;
      const dy = clientY < r.top ? r.top - clientY : clientY > r.bottom ? clientY - r.bottom : 0;
      if (dx <= 2 && dy <= 2) {
        return tok;
      }
      const score = dy * 10 + dx;
      if (score < bestScore) {
        bestScore = score;
        best = tok;
      }
    }
  }
  return best;
}

function hitTestProseTokenFallback(
  target: HTMLElement,
  firstNode: Text,
  clientX: number,
  clientY: number
): ProseWordToken | null {
  const text = firstNode.textContent || '';
  const rect = typeof target.getBoundingClientRect === 'function' ? target.getBoundingClientRect() : null;
  if (!rect || rect.width <= 0) {
    const b = findWordBounds(text, 0);
    return b.end > b.start ? { node: firstNode, start: b.start, end: b.end } : null;
  }
  const computed = typeof window !== 'undefined' && typeof window.getComputedStyle === 'function'
    ? window.getComputedStyle(target)
    : null;
  const padLeft = parseFloat(computed?.paddingLeft || target.style?.paddingLeft || '0') || 0;
  const padRight = parseFloat(computed?.paddingRight || target.style?.paddingRight || '0') || 0;
  const padTop = parseFloat(computed?.paddingTop || target.style?.paddingTop || '0') || 0;
  const contentLeft = rect.left + padLeft;
  const contentTop = rect.top + padTop;
  const contentWidth = Math.max(1, rect.width - padLeft - padRight);
  const fontSize = parseFloat(computed?.fontSize || target.style?.fontSize || '14') || 14;
  const lineHeight = parseFloat(computed?.lineHeight || '') || fontSize * 1.45;
  const fontFam = computed?.fontFamily || target.style?.fontFamily || "'DejaVu Sans', sans-serif";
  const fontCss = `${fontSize}px ${fontFam}`;
  const isCentered = (computed?.textAlign || target.style?.textAlign || '') === 'center';
  const spaceW = Math.max(3, measureTextWidthPx(' ', fontCss));
  const rawWords: Array<{ start: number; end: number; w: number }> = [];
  const wordRe = /\S+/g;
  let m: RegExpExecArray | null = wordRe.exec(text);
  while (m) {
    rawWords.push({
      start: m.index,
      end: m.index + m[0].length,
      w: measureTextWidthPx(m[0], fontCss),
    });
    m = wordRe.exec(text);
  }
  if (rawWords.length === 0) return null;

  const lines: Array<{ width: number; items: Array<{ start: number; end: number; x: number; w: number }> }> = [];
  let curItems: Array<{ start: number; end: number; x: number; w: number }> = [];
  let curW = 0;
  for (const rw of rawWords) {
    const nextW = curItems.length === 0 ? rw.w : curW + spaceW + rw.w;
    if (curItems.length > 0 && nextW > contentWidth) {
      lines.push({ width: curW, items: curItems });
      curItems = [{ start: rw.start, end: rw.end, x: 0, w: rw.w }];
      curW = rw.w;
    } else {
      const x = curItems.length === 0 ? 0 : curW + spaceW;
      curItems.push({ start: rw.start, end: rw.end, x, w: rw.w });
      curW = x + rw.w;
    }
  }
  if (curItems.length > 0) {
    lines.push({ width: curW, items: curItems });
  }

  const lineIdx = Math.max(0, Math.min(lines.length - 1, Math.floor((clientY - contentTop) / Math.max(1, lineHeight))));
  const line = lines[lineIdx];
  const lineLeft = isCentered ? contentLeft + Math.max(0, (contentWidth - line.width) * 0.5) : contentLeft;
  let picked = line.items[0];
  let bestDx = Number.POSITIVE_INFINITY;
  for (const it of line.items) {
    const lx = lineLeft + it.x;
    const rx = lx + it.w;
    const dx = clientX < lx ? lx - clientX : clientX > rx ? clientX - rx : 0;
    if (dx < bestDx) {
      bestDx = dx;
      picked = it;
    }
  }
  const b = findWordBounds(text, picked.start);
  return b.end > b.start ? { node: firstNode, start: b.start, end: b.end } : { node: firstNode, start: picked.start, end: picked.end };
}

function highlightWordInProse(target: HTMLElement, clientX: number, clientY: number): void {
  clearPageSelectionMarks();
  clearVisualSelectionChrome();
  const textNodes = collectProseTextNodes(target);
  if (textNodes.length === 0) {
    highlightBlockElementText(target);
    return;
  }
  const tokens: ProseWordToken[] = [];
  const tokRe = /[A-Za-z0-9_]+|[^\sA-Za-z0-9_]+/g;
  for (const tn of textNodes) {
    const txt = tn.textContent || '';
    tokRe.lastIndex = 0;
    let m: RegExpExecArray | null = tokRe.exec(txt);
    while (m) {
      tokens.push({ node: tn, start: m.index, end: m.index + m[0].length });
      m = tokRe.exec(txt);
    }
  }
  const hit = hitTestProseTokenViaRange(tokens, clientX, clientY)
    || hitTestProseTokenFallback(target, textNodes[0], clientX, clientY);
  if (!hit || hit.end <= hit.start) return;

  const text = hit.node.textContent || '';
  const chosen = text.slice(hit.start, hit.end);
  activePageSelectedText = chosen;

  const frag = typeof document.createDocumentFragment === 'function' ? document.createDocumentFragment() : null;
  const mark = document.createElement('mark');
  mark.className = SEL_MARK_CLASS;
  mark.textContent = chosen;
  applySolidSurface(mark, '#316ac5');
  if (mark.style) {
    mark.style.color = '#ffffff';
    mark.style.borderRadius = '1px';
  }
  if (frag) {
    if (hit.start > 0) frag.appendChild(document.createTextNode(text.slice(0, hit.start)));
    frag.appendChild(mark);
    if (hit.end < text.length) frag.appendChild(document.createTextNode(text.slice(hit.end)));
    hit.node.parentNode?.replaceChild(frag, hit.node);
  } else {
    target.innerHTML =
      `${escapeHtml(text.slice(0, hit.start))}<mark class="${SEL_MARK_CLASS}">${escapeHtml(chosen)}</mark>${escapeHtml(text.slice(hit.end))}`;
  }
  const rect = typeof target.getBoundingClientRect === 'function' ? target.getBoundingClientRect() : null;
  const mRect = typeof mark.getBoundingClientRect === 'function' ? mark.getBoundingClientRect() : rect;
  if (mRect && (mRect.width > 0 || mRect.height > 0)) {
    showFloatingSelectionBar(mRect.left, mRect.top, mRect.right, null);
  } else if (rect) {
    showFloatingSelectionBar(rect.left, rect.top, rect.right, null);
  }
}

function isSelectableProseTarget(el: HTMLElement | null): boolean {
  if (!el || typeof el.closest !== 'function') return false;
  if (
    el.closest('button, a, input, textarea, select, .window-header, .window-resize-handle, .desktop-icon, .file-card, .file-row, .ex-detail-row, .sidebar-task-item, .explorer-drive-card, #desktop-taskbar, #start-menu-popup, .xp-toolbar, .xp-menubar, .b-tabs-bar, #ed-syntax-view, .editor-syntax-view, #ed-autocomplete-popup') ||
    el.closest(`#${SEL_TOOLBAR_ID}`) ||
    el.closest('#hros-text-context-menu')
  ) {
    return false;
  }
  const frame = el.closest('.window-frame') as HTMLElement | null;
  if (!frame || SKIP_PROSE_WINDOW_IDS.has(frame.id)) return false;
  return Boolean(el.closest('.browser-page-body, .window-body'));
}

export function installTextSelectionController(): void {
  if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') return;
  ensureSelectionStyles();

  document.addEventListener('mousedown', evt => {
    const me = evt as MouseEvent;
    if (me.button !== 0) return;
    const target = me.target as HTMLElement | null;
    if (target && typeof target.closest === 'function') {
      if (target.closest(`#${SEL_TOOLBAR_ID}`) || target.closest('.hros-sel-handle') || target.closest('#hros-text-context-menu')) {
        return;
      }
    }

    const clickScope: EventTarget | null =
      target && typeof target.closest === 'function'
        ? target.closest(`mark.${SEL_MARK_CLASS}`)?.parentElement || target
        : target;
    const now = Date.now();
    const closeInSpace = Math.hypot(me.clientX - lastClickX, me.clientY - lastClickY) <= MULTI_TAP_MAX_DIST_PX;
    clickStreak = (clickScope === lastClickTarget && now - lastClickTimeMs <= MULTI_TAP_WINDOW_MS && closeInSpace)
      ? Math.min(3, clickStreak + 1)
      : 1;
    lastClickTimeMs = now;
    lastClickX = me.clientX;
    lastClickY = me.clientY;
    lastClickTarget = clickScope;

    if (isSelectableTextField(target)) {
      clearPageSelectionMarks();
      const idx = caretIndexFromClientX(target, me.clientX, me.clientY);
      if (clickStreak === 2) {
        me.preventDefault();
        const bounds = findWordBounds(target.value || '', idx);
        applyFieldSelection(target, bounds.start, bounds.end, true);
        draggingField = null;
        return;
      }
      if (clickStreak >= 3) {
        me.preventDefault();
        applyFieldSelection(target, 0, (target.value || '').length, true);
        draggingField = null;
        return;
      }
      draggingField = target;
      applyFieldSelection(target, idx, idx, false);
      return;
    }

    clearVisualSelectionChrome();
    activeField = null;
    if (target && isSelectableProseTarget(target)) {
      if (clickStreak === 2) {
        me.preventDefault();
        highlightWordInProse(target, me.clientX, me.clientY);
        return;
      }
      if (clickStreak >= 3) {
        me.preventDefault();
        const block = (target.closest('p, h1, h2, h3, h4, li, pre, td, div') as HTMLElement | null) || target;
        highlightBlockElementText(block);
        return;
      }
    }
    clearPageSelectionMarks();
  }, true);

  document.addEventListener('mousemove', evt => {
    const me = evt as MouseEvent;
    if (draggingHandle && activeField) {
      const idx = caretIndexFromClientX(activeField, me.clientX, me.clientY);
      const curStart = Math.min(fieldAnchorIdx, fieldFocusIdx);
      const curEnd = Math.max(fieldAnchorIdx, fieldFocusIdx);
      if (draggingHandle === 'start') {
        applyFieldSelection(activeField, curEnd, idx, true);
      } else {
        applyFieldSelection(activeField, curStart, idx, true);
      }
      return;
    }
    if (draggingField) {
      const idx = caretIndexFromClientX(draggingField, me.clientX, me.clientY);
      if (idx !== fieldFocusIdx) {
        applyFieldSelection(draggingField, fieldAnchorIdx, idx, true);
      }
    }
  });

  document.addEventListener('mouseup', () => {
    draggingField = null;
    draggingHandle = null;
  });

  document.addEventListener('keydown', evt => {
    const ke = evt as KeyboardEvent;
    if (ke.key === 'Escape' || ke.key === 'Esc') {
      clearVisualSelectionChrome();
      clearPageSelectionMarks();
      return;
    }
    const target = (isSelectableTextField(ke.target) ? ke.target : activeField) as HTMLInputElement | HTMLTextAreaElement | null;
    if (!target || !isSelectableTextField(target)) return;
    if (ke.ctrlKey && !ke.altKey && !ke.shiftKey && (ke.key || '').toLowerCase() === 'a') {
      ke.preventDefault();
      applyFieldSelection(target, 0, (target.value || '').length, true);
      return;
    }
    if (ke.shiftKey && !ke.altKey && !ke.metaKey) {
      const val = target.value || '';
      const curStart = typeof target.selectionStart === 'number' ? target.selectionStart : fieldFocusIdx;
      const curEnd = typeof target.selectionEnd === 'number' ? target.selectionEnd : curStart;
      if (curStart === curEnd) {
        fieldAnchorIdx = curStart;
        fieldFocusIdx = curStart;
      }
      let nextFocus: number | null = null;
      if (ke.key === 'ArrowLeft') {
        nextFocus = ke.ctrlKey ? findPrevWordOffset(val, fieldFocusIdx) : Math.max(0, fieldFocusIdx - 1);
      } else if (ke.key === 'ArrowRight') {
        nextFocus = ke.ctrlKey ? findNextWordOffset(val, fieldFocusIdx) : Math.min(val.length, fieldFocusIdx + 1);
      } else if (ke.key === 'Home') {
        nextFocus = 0;
      } else if (ke.key === 'End') {
        nextFocus = val.length;
      }
      if (nextFocus !== null) {
        ke.preventDefault();
        applyFieldSelection(target, fieldAnchorIdx, nextFocus, true);
        return;
      }
    }
    if (!ke.shiftKey && !ke.ctrlKey && !ke.altKey && (ke.key === 'ArrowLeft' || ke.key === 'ArrowRight' || ke.key === 'Home' || ke.key === 'End' || ke.key.length === 1 || ke.key === 'Backspace' || ke.key === 'Delete')) {
      clearVisualSelectionChrome();
    }
  });
}
