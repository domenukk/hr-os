/**
 * HR-Code 6.0 Autocomplete Engine & Floating Completion Popup
 * ===========================================================
 * Strongly-typed completion catalog and keyboard/mouse popup for HR-Lang keywords,
 * WASM/host runtime bindings, guest SDK APIs, active file symbols, and snippets.
 */

import { applySolidSurface } from '../core/surface';
import { HR_CODE_SNIPPETS, escapeHtmlFast, extractHrOutline } from '../core/hr_syntax';
import { EditorCursor2DController } from './editor_chrome';

export enum AutocompleteKind {
  Keyword = 'kw',
  Api = 'api',
  Symbol = 'sym',
  Snippet = 'snip',
}

export interface AutocompleteItem {
  readonly label: string;
  readonly insertText: string;
  readonly kind: AutocompleteKind;
  readonly detail: string;
}

export interface CompletionPrefixInfo {
  readonly prefix: string;
  readonly startCol: number;
}

const MAX_COMPLETION_ITEMS = 10;
const LINE_HEIGHT_PX = 17;
const CHAR_WIDTH_PX = 6.6;
const GUTTER_OFFSET_PX = 50;
const POPUP_WIDTH_PX = 256;
const POPUP_MAX_HEIGHT_PX = 168;
const POPUP_ID = 'ed-autocomplete-popup';

const KIND_BADGE_COLORS: Readonly<Record<AutocompleteKind, string>> = {
  [AutocompleteKind.Keyword]: '#1d4ed8',
  [AutocompleteKind.Api]: '#0f766e',
  [AutocompleteKind.Symbol]: '#7c3aed',
  [AutocompleteKind.Snippet]: '#b45309',
};

const HR_STATIC_COMPLETIONS: readonly AutocompleteItem[] = [
  { label: 'cook', insertText: 'cook ', kind: AutocompleteKind.Keyword, detail: 'declare function' },
  { label: 'cooked', insertText: 'cooked ', kind: AutocompleteKind.Keyword, detail: 'return value' },
  { label: 'drip', insertText: 'drip ', kind: AutocompleteKind.Keyword, detail: 'declare struct' },
  { label: 'mood', insertText: 'mood ', kind: AutocompleteKind.Keyword, detail: 'declare enum' },
  { label: 'aura', insertText: 'aura ', kind: AutocompleteKind.Keyword, detail: 'declare trait' },
  { label: 'vibe', insertText: 'vibe ', kind: AutocompleteKind.Keyword, detail: 'branch / if' },
  { label: 'vibe_check', insertText: 'vibe_check ', kind: AutocompleteKind.Keyword, detail: 'match expression' },
  { label: 'doomscroll', insertText: 'doomscroll ', kind: AutocompleteKind.Keyword, detail: 'loop statement' },
  { label: 'lock_in', insertText: 'lock_in ', kind: AutocompleteKind.Keyword, detail: 'immutable binding' },
  { label: 'og', insertText: 'og ', kind: AutocompleteKind.Keyword, detail: 'constant / original' },
  { label: 'fr', insertText: 'fr ', kind: AutocompleteKind.Keyword, detail: 'boolean true / assert' },
  { label: 'jk', insertText: 'jk ', kind: AutocompleteKind.Keyword, detail: 'mutable local var' },
  { label: 'd-_-b', insertText: 'd-_-b', kind: AutocompleteKind.Keyword, detail: 'i32 integer type' },
  { label: 'app', insertText: 'app ', kind: AutocompleteKind.Keyword, detail: 'HR-OS app container' },
  { label: 'ui:', insertText: 'ui: `\n    \n  `,', kind: AutocompleteKind.Keyword, detail: 'HTML UI template' },
  { label: 'style:', insertText: 'style: `\n    \n  `,', kind: AutocompleteKind.Keyword, detail: 'CSS style block' },
  { label: 'script:', insertText: 'script: `\n    \n  `', kind: AutocompleteKind.Keyword, detail: 'guest JS script' },
  { label: 'ui_set_text', insertText: 'ui_set_text {{count-val}} / state_count // >_<', kind: AutocompleteKind.Api, detail: 'WASM -> DOM text' },
  { label: 'ui_notify', insertText: 'ui_notify {{Ready}} // >_<', kind: AutocompleteKind.Api, detail: 'WASM -> host toast' },
  { label: 'vfs_sync', insertText: 'vfs_sync {{/mnt/usb/app.hrapp}} / state_count // >_<', kind: AutocompleteKind.Api, detail: 'WASM -> VFS/ExFAT' },
  { label: 'hr_print_i32', insertText: 'hr_print_i32 state_count // >_<', kind: AutocompleteKind.Api, detail: 'WASM stdout i32' },
  { label: 'hr_print_str', insertText: 'hr_print_str {{hello}} // >_<', kind: AutocompleteKind.Api, detail: 'WASM stdout text' },
  { label: 'window.hrOs.api.get', insertText: "window.hrOs.api.get('/api/kernel/status')", kind: AutocompleteKind.Api, detail: 'REST GET via RPC' },
  { label: 'window.hrOs.api.post', insertText: "window.hrOs.api.post('/api/kernel/status', {})", kind: AutocompleteKind.Api, detail: 'REST POST via RPC' },
  { label: 'window.hrOs.api.request', insertText: "window.hrOs.api.request('GET', '/api/kernel/status')", kind: AutocompleteKind.Api, detail: 'REST request RPC' },
  { label: 'window.hrOs.vfs.readFile', insertText: "window.hrOs.vfs.readFile('state.json')", kind: AutocompleteKind.Api, detail: 'read app jail file' },
  { label: 'window.hrOs.vfs.writeFile', insertText: "window.hrOs.vfs.writeFile('state.json', '{}')", kind: AutocompleteKind.Api, detail: 'write app jail file' },
  { label: 'window.hrOs.vfs.deleteFile', insertText: "window.hrOs.vfs.deleteFile('state.json')", kind: AutocompleteKind.Api, detail: 'delete app jail file' },
  { label: 'window.hrOs.audio.playTone', insertText: 'window.hrOs.audio.playTone(440, 120)', kind: AutocompleteKind.Api, detail: 'synth audio tone' },
  { label: 'window.hrOs.ipc.invokeHr', insertText: "window.hrOs.ipc.invokeHr('CommandInc_Click', [0])", kind: AutocompleteKind.Api, detail: 'call HR WASM export' },
  { label: 'window.hrOs.ui.notify', insertText: "window.hrOs.ui.notify('Done', 'info')", kind: AutocompleteKind.Api, detail: 'desktop notification' },
  { label: 'window.hrOs.system.getStats', insertText: 'window.hrOs.system.getStats()', kind: AutocompleteKind.Api, detail: 'live node telemetry' },
  { label: 'window.hrOs.apps.list', insertText: 'window.hrOs.apps.list()', kind: AutocompleteKind.Api, detail: 'list installed apps' },
  { label: 'window.hrOs.apps.launch', insertText: "window.hrOs.apps.launch('app-paint')", kind: AutocompleteKind.Api, detail: 'launch another app' },
  { label: 'window.hrOs.bus.publish', insertText: "window.hrOs.bus.publish('topic', {})", kind: AutocompleteKind.Api, detail: 'broadcast IPC event' },
  { label: 'window.hrOs.bus.subscribe', insertText: "window.hrOs.bus.subscribe('topic', (data) => {})", kind: AutocompleteKind.Api, detail: 'listen IPC topic' },
  { label: 'window.hrOs.bus.request', insertText: "window.hrOs.bus.request('app-id', 'ping', {})", kind: AutocompleteKind.Api, detail: 'app-to-app RPC call' },
  { label: 'window.hrOs.bus.onRequest', insertText: "window.hrOs.bus.onRequest('ping', (req) => req)", kind: AutocompleteKind.Api, detail: 'handle incoming RPC' },
  { label: 'window.hrOs.clipboard.read', insertText: 'window.hrOs.clipboard.read()', kind: AutocompleteKind.Api, detail: 'read host clipboard' },
  { label: 'window.hrOs.clipboard.write', insertText: "window.hrOs.clipboard.write('text')", kind: AutocompleteKind.Api, detail: 'write host clipboard' },
  { label: 'window.hrOs.shared.list', insertText: 'window.hrOs.shared.list()', kind: AutocompleteKind.Api, detail: 'list /shared files' },
  { label: 'window.hrOs.shared.readFile', insertText: "window.hrOs.shared.readFile('note.json')", kind: AutocompleteKind.Api, detail: 'read /shared file' },
  { label: 'window.hrOs.shared.writeFile', insertText: "window.hrOs.shared.writeFile('note.json', '{}')", kind: AutocompleteKind.Api, detail: 'write /shared file' },
  { label: 'permissions:', insertText: 'permissions: ["wasm", "ui", "ipc", "apps", "clipboard", "vfs:shared"],', kind: AutocompleteKind.Keyword, detail: 'manifest capabilities' },
  { label: 'backend:', insertText: 'backend: { routes: { "POST /action": "CommandInc_Click" } },', kind: AutocompleteKind.Keyword, detail: 'REST -> WASM routes' },
];

export function extractCompletionPrefix(
  source: string,
  line: number,
  col: number
): CompletionPrefixInfo {
  const lines = (source || '').replace(/\r\n/g, '\n').split('\n');
  const clampedLine = Math.max(1, Math.min(lines.length, line));
  const curLine = lines[clampedLine - 1] || '';
  const endIdx = Math.max(0, Math.min(curLine.length, col - 1));
  let startIdx = endIdx;
  while (startIdx > 0 && /[a-zA-Z0-9_.:-]/.test(curLine[startIdx - 1])) {
    startIdx--;
  }
  return {
    prefix: curLine.slice(startIdx, endIdx),
    startCol: startIdx + 1,
  };
}

export function queryHrCompletions(
  source: string,
  line: number,
  col: number
): AutocompleteItem[] {
  const { prefix } = extractCompletionPrefix(source, line, col);
  const needle = prefix.toLowerCase();
  const outline = extractHrOutline(source || '');
  const dynamicItems: AutocompleteItem[] = [];
  for (const fnName of outline.functions) {
    dynamicItems.push({
      label: fnName,
      insertText: `${fnName}`,
      kind: AutocompleteKind.Symbol,
      detail: 'cook fn in buffer',
    });
  }
  for (const stName of outline.structs) {
    dynamicItems.push({
      label: stName,
      insertText: stName,
      kind: AutocompleteKind.Symbol,
      detail: 'drip struct in buffer',
    });
  }
  const snippetItems: AutocompleteItem[] = Object.entries(HR_CODE_SNIPPETS).map(([key, snip]) => ({
    label: `snip:${key}`,
    insertText: snip.code.trim(),
    kind: AutocompleteKind.Snippet,
    detail: snip.label,
  }));

  const combined: AutocompleteItem[] = [
    ...dynamicItems,
    ...HR_STATIC_COMPLETIONS,
    ...snippetItems,
  ];
  const seen = new Set<string>();
  const prefixMatches: AutocompleteItem[] = [];
  const containsMatches: AutocompleteItem[] = [];
  for (const item of combined) {
    if (seen.has(item.label)) continue;
    seen.add(item.label);
    const low = item.label.toLowerCase();
    if (!needle || low.startsWith(needle)) {
      prefixMatches.push(item);
    } else if (low.includes(needle) || item.detail.toLowerCase().includes(needle)) {
      containsMatches.push(item);
    }
  }
  return [...prefixMatches, ...containsMatches].slice(0, MAX_COMPLETION_ITEMS);
}

export interface EditorAutocompleteController {
  open: () => void;
  close: () => void;
  toggle: () => void;
  isOpen: () => boolean;
  refreshIfOpen: () => void;
  handleKey: (e: KeyboardEvent) => boolean;
  acceptSelected: () => boolean;
  destroy: () => void;
}

export function createEditorAutocompleteController(opts: {
  syntaxView: HTMLElement | null;
  textarea: HTMLTextAreaElement;
  cursor: EditorCursor2DController;
  isSyntaxMode: () => boolean;
  isCodeBehind: () => boolean;
  syncSyntaxView: () => void;
  onStatusHint?: (msg: string) => void;
}): EditorAutocompleteController {
  let openState = false;
  let items: AutocompleteItem[] = [];
  let selectedIdx = 0;
  let popupEl: HTMLElement | null = null;

  const ensurePopup = (): HTMLElement | null => {
    const host = opts.syntaxView?.parentElement;
    if (!host || typeof document === 'undefined') return null;
    if (popupEl && popupEl.parentNode === host) return popupEl;
    const existing = host.querySelector(`#${POPUP_ID}`) as HTMLElement | null;
    if (existing) {
      popupEl = existing;
      return popupEl;
    }
    const el = document.createElement('div');
    el.id = POPUP_ID;
    el.style.cssText =
      `position:absolute;display:none;width:${POPUP_WIDTH_PX}px;max-height:${POPUP_MAX_HEIGHT_PX}px;` +
      `overflow-y:auto;background-color:#ffffff;border:1px solid #245edb;z-index:30;` +
      `font-family:DejaVu Sans Mono,monospace;font-size:10px;box-sizing:border-box;padding:2px;`;
    applySolidSurface(el, '#ffffff');
    host.appendChild(el);
    popupEl = el;
    return popupEl;
  };

  const close = (): void => {
    openState = false;
    items = [];
    selectedIdx = 0;
    if (popupEl) {
      popupEl.style.display = 'none';
      popupEl.innerHTML = '';
    }
  };

  const acceptAt = (index: number): boolean => {
    const chosen = items[index];
    if (!chosen) return false;
    const source = opts.textarea.value || '';
    const { startCol } = extractCompletionPrefix(source, opts.cursor.line, opts.cursor.col);
    const lines = source.replace(/\r\n/g, '\n').split('\n');
    opts.cursor.clampToSource(source);
    const curLine = lines[opts.cursor.line - 1] || '';
    const withoutPrefix = curLine.slice(0, startCol - 1) + curLine.slice(opts.cursor.col - 1);
    opts.cursor.pushUndo(source);
    lines[opts.cursor.line - 1] = withoutPrefix;
    opts.cursor.col = startCol;
    const baseText = lines.join('\n');
    const updated = opts.cursor.insertText(baseText, chosen.insertText);
    opts.textarea.value = updated;
    close();
    opts.syncSyntaxView();
    opts.onStatusHint?.(`Completed ${chosen.label}`);
    return true;
  };

  const renderPopup = (): void => {
    const el = ensurePopup();
    if (!el || !openState || items.length === 0) {
      if (el) el.style.display = 'none';
      return;
    }
    const scrollTop = opts.syntaxView?.scrollTop || 0;
    const hostH = opts.syntaxView?.clientHeight || 240;
    const hostW = opts.syntaxView?.clientWidth || 380;
    const { startCol } = extractCompletionPrefix(
      opts.textarea.value || '',
      opts.cursor.line,
      opts.cursor.col
    );
    const rawTop = (opts.cursor.line - 1) * LINE_HEIGHT_PX - scrollTop + LINE_HEIGHT_PX + 2;
    const estH = Math.min(POPUP_MAX_HEIGHT_PX, items.length * 18 + 6);
    const topPx = rawTop + estH > hostH ? Math.max(4, rawTop - estH - LINE_HEIGHT_PX - 2) : Math.max(4, rawTop);
    const rawLeft = GUTTER_OFFSET_PX + Math.max(0, startCol - 1) * CHAR_WIDTH_PX;
    const leftPx = Math.max(46, Math.min(Math.max(46, hostW - POPUP_WIDTH_PX - 6), Math.round(rawLeft)));

    el.style.top = `${topPx}px`;
    el.style.left = `${leftPx}px`;
    el.style.display = 'block';
    applySolidSurface(el, '#ffffff');
    el.innerHTML = '';

    items.forEach((item, idx) => {
      const row = document.createElement('div');
      const active = idx === selectedIdx;
      const bg = active ? '#316ac5' : '#ffffff';
      const fg = active ? '#ffffff' : '#0f172a';
      const detailFg = active ? '#dbeafe' : '#64748b';
      const badgeBg = active ? '#1d4ed8' : KIND_BADGE_COLORS[item.kind];
      row.setAttribute('data-ac-idx', String(idx));
      row.style.cssText =
        `display:flex;align-items:center;justify-content:space-between;gap:6px;padding:2px 4px;` +
        `cursor:pointer;white-space:nowrap;overflow:hidden;background-color:${bg};color:${fg};`;
      applySolidSurface(row, bg);
      row.innerHTML =
        `<span style="display:inline-flex;align-items:center;gap:4px;overflow:hidden;text-overflow:ellipsis;">` +
          `<span style="background-color:${badgeBg};color:#ffffff;font-size:8px;padding:0 3px;font-weight:bold;">${escapeHtmlFast(item.kind)}</span>` +
          `<span style="font-weight:${active ? 'bold' : 'normal'};">${escapeHtmlFast(item.label)}</span>` +
        `</span>` +
        `<span style="font-size:8.5px;color:${detailFg};flex-shrink:0;">${escapeHtmlFast(item.detail)}</span>`;
      row.onmouseenter = () => {
        if (selectedIdx !== idx) {
          selectedIdx = idx;
          renderPopup();
        }
      };
      row.onmousedown = (evt: MouseEvent) => {
        evt.preventDefault();
        evt.stopPropagation();
        acceptAt(idx);
      };
      el.appendChild(row);
    });
  };

  const open = (): void => {
    if (!opts.isCodeBehind() || !opts.isSyntaxMode()) {
      close();
      return;
    }
    items = queryHrCompletions(opts.textarea.value || '', opts.cursor.line, opts.cursor.col);
    if (items.length === 0) {
      close();
      return;
    }
    openState = true;
    selectedIdx = Math.min(selectedIdx, items.length - 1);
    renderPopup();
  };

  const toggle = (): void => {
    if (openState) close();
    else open();
  };

  const refreshIfOpen = (): void => {
    if (!openState) return;
    items = queryHrCompletions(opts.textarea.value || '', opts.cursor.line, opts.cursor.col);
    if (items.length === 0) {
      close();
      return;
    }
    selectedIdx = Math.min(selectedIdx, items.length - 1);
    renderPopup();
  };

  const handleKey = (e: KeyboardEvent): boolean => {
    if (!openState || items.length === 0) return false;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      selectedIdx = (selectedIdx + 1) % items.length;
      renderPopup();
      return true;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      selectedIdx = (selectedIdx - 1 + items.length) % items.length;
      renderPopup();
      return true;
    }
    if (e.key === 'Enter' || e.key === 'Tab') {
      e.preventDefault();
      return acceptAt(selectedIdx);
    }
    if (e.key === 'Escape' || e.key === 'Esc') {
      e.preventDefault();
      close();
      return true;
    }
    return false;
  };

  return {
    open,
    close,
    toggle,
    isOpen: () => openState,
    refreshIfOpen,
    handleKey,
    acceptSelected: () => acceptAt(selectedIdx),
    destroy: () => {
      close();
      if (popupEl && popupEl.parentNode && typeof popupEl.parentNode.removeChild === 'function') {
        popupEl.parentNode.removeChild(popupEl);
      }
      popupEl = null;
    },
  };
}
