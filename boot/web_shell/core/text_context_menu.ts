/**
 * HR-OS Cobalt Classic Text & Link Right-Click / Long-Press Context Menu
 * =======================================================================
 * Renders an authentic Cobalt Classic popup menu with a soft `#eef3fa` left
 * icon gutter, crisp vector action glyphs, tabular shortcut hints, and live
 * Android system clipboard synchronization across inputs, textareas, code
 * editors, terminals, and rendered web pages.
 */

import { ClipboardManager } from './clipboard';
import { applySolidSurface } from './surface';
import {
  clearVisualSelectionChrome,
  getActiveSelectedText,
  highlightBlockElementText,
  selectFieldRange,
} from './text_selection';
import { escapeHtml } from './types';
import { SVG_ICONS } from '../ui/icons';

const TEXT_MENU_ID = 'hros-text-context-menu';
const MENU_MIN_WIDTH_PX = 186;
const MENU_DEDUP_WINDOW_MS = 90;
const SKIP_WINDOW_IDS: ReadonlySet<string> = new Set(['win-app-minesweeper', 'win-app-doom']);

let lastContextMenuAtMs = 0;

const CTX_ICONS = {
  cut: SVG_ICONS.ctxCut,
  copy: SVG_ICONS.ctxCopy,
  paste: SVG_ICONS.ctxPaste,
  del: SVG_ICONS.ctxDel,
  selectAll: SVG_ICONS.ctxSelectAll,
  link: SVG_ICONS.ctxLink,
  clear: SVG_ICONS.ctxClear,
};

interface TextMenuAction {
  id: string;
  label: string;
  iconSvg: string;
  shortcut?: string;
  disabled?: boolean;
  separatorBefore?: boolean;
  run: () => void;
}

function dismissTextContextMenu(): void {
  if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
    return;
  }
  document.getElementById(TEXT_MENU_ID)?.remove();
}

function isEditableField(el: HTMLElement | null): el is HTMLInputElement | HTMLTextAreaElement {
  if (!el || typeof el.tagName !== 'string') {
    return false;
  }
  const tag = el.tagName.toUpperCase();
  if (tag === 'TEXTAREA') {
    return true;
  }
  if (tag === 'INPUT') {
    const t = String((el as HTMLInputElement).type || 'text').toLowerCase();
    return !['button', 'checkbox', 'color', 'file', 'hidden', 'image', 'radio', 'range', 'reset', 'submit'].includes(t);
  }
  return false;
}

function shouldSkipCustomAppSurface(target: HTMLElement): boolean {
  if (typeof target.closest !== 'function') {
    return false;
  }
  if (
    target.closest('.window-header') ||
    target.closest('.desktop-icon') ||
    target.closest('#desktop-taskbar') ||
    target.closest('#taskbar') ||
    target.closest('#start-menu-popup') ||
    target.closest(`#${TEXT_MENU_ID}`) ||
    target.closest('#hros-selection-toolbar')
  ) {
    return true;
  }
  const winFrame = target.closest('.window-frame') as HTMLElement | null;
  if (!winFrame) {
    return true;
  }
  if (SKIP_WINDOW_IDS.has(winFrame.id)) {
    return true;
  }
  if (winFrame.id === 'win-app-paint' && (target.tagName === 'CANVAS' || Boolean(target.closest('.paint-swatch')))) {
    return true;
  }
  return false;
}

function readEditableSelection(field: HTMLInputElement | HTMLTextAreaElement): { start: number; end: number; selected: string } {
  const val = field.value || '';
  const start = typeof field.selectionStart === 'number' ? field.selectionStart : 0;
  const end = typeof field.selectionEnd === 'number' ? field.selectionEnd : 0;
  return { start, end, selected: end > start ? val.slice(start, end) : '' };
}

function insertIntoEditable(field: HTMLInputElement | HTMLTextAreaElement, text: string): void {
  if (field.readOnly || field.disabled) {
    return;
  }
  const val = field.value || '';
  const start = typeof field.selectionStart === 'number' ? field.selectionStart : val.length;
  const end = typeof field.selectionEnd === 'number' ? field.selectionEnd : start;
  field.value = val.slice(0, start) + text + val.slice(end);
  const next = start + text.length;
  if (typeof field.setSelectionRange === 'function') {
    field.setSelectionRange(next, next);
  } else {
    field.selectionStart = next;
    field.selectionEnd = next;
  }
  field.dispatchEvent?.(new Event('input', { bubbles: true }));
}

function buildEditableActions(field: HTMLInputElement | HTMLTextAreaElement): TextMenuAction[] {
  const { start, end, selected } = readEditableSelection(field);
  const hasVal = (field.value || '').length > 0;
  const writable = !field.readOnly && !field.disabled;
  const actions: TextMenuAction[] = [
    {
      id: 'txt-ctx-cut',
      label: 'Cut',
      iconSvg: CTX_ICONS.cut,
      shortcut: 'Ctrl+X',
      disabled: !writable || !hasVal,
      run: () => {
        const textToCut = selected || field.value || '';
        if (!textToCut) return;
        ClipboardManager.setText(textToCut);
        if (end > start) {
          field.value = field.value.slice(0, start) + field.value.slice(end);
          selectFieldRange(field, start, start, false);
        } else {
          field.value = '';
          selectFieldRange(field, 0, 0, false);
        }
        field.dispatchEvent?.(new Event('input', { bubbles: true }));
      },
    },
    {
      id: 'txt-ctx-copy',
      label: selected ? 'Copy Selection' : 'Copy',
      iconSvg: CTX_ICONS.copy,
      shortcut: 'Ctrl+C',
      disabled: !hasVal,
      run: () => {
        const textToCopy = selected || field.value || '';
        if (textToCopy) {
          ClipboardManager.setText(textToCopy);
        }
        clearVisualSelectionChrome();
      },
    },
    {
      id: 'txt-ctx-paste',
      label: 'Paste',
      iconSvg: CTX_ICONS.paste,
      shortcut: 'Ctrl+V',
      disabled: !writable,
      run: () => {
        const cached = ClipboardManager.getText();
        if (cached) {
          insertIntoEditable(field, cached);
          clearVisualSelectionChrome();
        }
        ClipboardManager.syncFromHostAsync().then(fresh => {
          if (fresh && fresh !== cached && !cached) {
            insertIntoEditable(field, fresh);
            clearVisualSelectionChrome();
          }
        }).catch(err => {
          console.debug('[TextContextMenu] Host clipboard paste sync skipped:', err);
        });
      },
    },
    {
      id: 'txt-ctx-delete',
      label: 'Delete',
      iconSvg: CTX_ICONS.del,
      disabled: !writable || !hasVal,
      run: () => {
        if (end > start) {
          field.value = field.value.slice(0, start) + field.value.slice(end);
          selectFieldRange(field, start, start, false);
        } else {
          field.value = '';
          selectFieldRange(field, 0, 0, false);
        }
        field.dispatchEvent?.(new Event('input', { bubbles: true }));
      },
    },
    {
      id: 'txt-ctx-select-all',
      label: 'Select All',
      iconSvg: CTX_ICONS.selectAll,
      shortcut: 'Ctrl+A',
      separatorBefore: true,
      disabled: !hasVal,
      run: () => {
        if (typeof field.focus === 'function') field.focus();
        selectFieldRange(field, 0, (field.value || '').length, true);
      },
    },
  ];
  if (field.tagName.toUpperCase() === 'INPUT') {
    actions.push({
      id: 'txt-ctx-clear',
      label: 'Clear',
      iconSvg: CTX_ICONS.clear,
      disabled: !writable || !hasVal,
      run: () => {
        field.value = '';
        selectFieldRange(field, 0, 0, false);
        field.dispatchEvent?.(new Event('input', { bubbles: true }));
      },
    });
  }
  return actions;
}

function buildContentActions(target: HTMLElement): TextMenuAction[] {
  const activeSel = getActiveSelectedText().trim();
  const fallbackText = (target.textContent || '').trim().slice(0, 2048);
  const linkEl = typeof target.closest === 'function' ? (target.closest('a[href]') as HTMLAnchorElement | null) : null;
  const href = linkEl ? String(linkEl.getAttribute('href') || '').trim() : '';

  const actions: TextMenuAction[] = [
    {
      id: 'txt-ctx-copy',
      label: activeSel ? 'Copy Selection' : 'Copy Text',
      iconSvg: CTX_ICONS.copy,
      shortcut: 'Ctrl+C',
      disabled: !activeSel && !fallbackText,
      run: () => {
        const chosen = activeSel || fallbackText;
        if (chosen) ClipboardManager.setText(chosen);
      },
    },
  ];
  if (href && !href.toLowerCase().startsWith('javascript:')) {
    actions.push({
      id: 'txt-ctx-copy-link',
      label: 'Copy Link',
      iconSvg: CTX_ICONS.link,
      run: () => ClipboardManager.setText(href),
    });
  }
  actions.push({
    id: 'txt-ctx-select-all',
    label: 'Select All',
    iconSvg: CTX_ICONS.selectAll,
    shortcut: 'Ctrl+A',
    separatorBefore: true,
    run: () => {
      const container = typeof target.closest === 'function'
        ? (target.closest('.browser-page-body, .window-body') as HTMLElement | null) || target
        : target;
      highlightBlockElementText(container);
    },
  });
  return actions;
}

function openTextMenuAt(clientX: number, clientY: number, actions: TextMenuAction[]): void {
  if (typeof document === 'undefined' || !document.body || actions.length === 0) {
    return;
  }
  dismissTextContextMenu();
  document.getElementById('hros-selection-toolbar')?.remove();
  document.getElementById('desktop-context-menu')?.remove();
  document.getElementById('desktop-context-submenu')?.remove();

  ClipboardManager.syncFromHostAsync().catch(err => {
    console.debug('[TextContextMenu] Background clipboard warm skipped:', err);
  });

  const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
  const estH = actions.length * 26 + 14;
  const left = Math.max(4, Math.min(clientX, vw - MENU_MIN_WIDTH_PX - 6));
  const top = Math.max(4, Math.min(clientY, vh - estH - 40));

  const menu = document.createElement('div');
  menu.id = TEXT_MENU_ID;
  menu.style.cssText =
    `position:fixed;left:${left}px;top:${top}px;min-width:${MENU_MIN_WIDTH_PX}px;` +
    'background-color:#ffffff;border:1px solid #5b7ea8;border-right:2px solid #415c80;border-bottom:2px solid #415c80;' +
    'padding:2px;z-index:1000005;font-family:DejaVu Sans,sans-serif;font-size:11px;' +
    'color:#0f172a;user-select:none;box-sizing:border-box;';
  applySolidSurface(menu, '#ffffff');

  const openX = clientX;
  const openY = clientY;
  let draggedAfterOpen = false;
  let menuActivated = false;
  const markIfDragged = (ev: MouseEvent): void => {
    if (!draggedAfterOpen && Math.hypot(ev.clientX - openX, ev.clientY - openY) >= 4) {
      draggedAfterOpen = true;
    }
  };
  menu.onmousemove = markIfDragged;

  for (const act of actions) {
    if (act.separatorBefore) {
      const sep = document.createElement('div');
      sep.style.cssText = 'height:1px;background-color:#d5e0f0;margin:2px 4px 2px 30px;';
      menu.appendChild(sep);
    }
    const row = document.createElement('div');
    row.id = act.id;
    row.style.cssText =
      'display:flex;align-items:center;min-height:24px;box-sizing:border-box;border-radius:1px;' +
      `cursor:${act.disabled ? 'default' : 'pointer'};color:${act.disabled ? '#94a3b8' : '#0f172a'};`;
    const gutter =
      `<span class="ctx-gutter" style="width:26px;height:24px;flex-shrink:0;display:flex;align-items:center;` +
      `justify-content:center;background-color:#eef3fa;border-right:1px solid #d5e0f0;` +
      `opacity:${act.disabled ? '0.45' : '1'};">${act.iconSvg}</span>`;
    const shortcutHtml = act.shortcut
      ? `<span class="ctx-kbd" style="font-size:10px;color:#64748b;margin-left:auto;padding-left:14px;">${escapeHtml(act.shortcut)}</span>`
      : '';
    row.innerHTML =
      `${gutter}<span style="display:flex;align-items:center;flex:1;padding:3px 10px 3px 8px;">` +
      `<span>${escapeHtml(act.label)}</span>${shortcutHtml}</span>`;
    const gutterSpan = row.querySelector('.ctx-gutter') as HTMLElement | null;
    if (gutterSpan) {
      applySolidSurface(gutterSpan, '#eef3fa');
    }
    row.onmousedown = (ev: MouseEvent) => {
      ev.preventDefault();
      ev.stopPropagation();
    };
    if (!act.disabled) {
      const kbdSpan = row.querySelector('.ctx-kbd') as HTMLElement | null;
      const setHovered = (hovered: boolean): void => {
        if (hovered) {
          applySolidSurface(row, '#316ac5');
          row.style.color = '#ffffff';
          if (kbdSpan) kbdSpan.style.color = '#dbeafe';
          if (gutterSpan) {
            applySolidSurface(gutterSpan, '#c1d2ee');
            gutterSpan.style.borderRight = '1px solid #316ac5';
          }
        } else {
          row.style.backgroundImage = '';
          row.style.backgroundColor = 'transparent';
          row.style.color = '#0f172a';
          if (kbdSpan) kbdSpan.style.color = '#64748b';
          if (gutterSpan) {
            applySolidSurface(gutterSpan, '#eef3fa');
            gutterSpan.style.borderRight = '1px solid #d5e0f0';
          }
        }
      };
      const activateRow = (ev: MouseEvent): void => {
        if (menuActivated) return;
        menuActivated = true;
        ev.preventDefault();
        ev.stopPropagation();
        dismissTextContextMenu();
        act.run();
      };
      row.onmouseover = () => setHovered(true);
      row.onmousemove = (ev: MouseEvent) => {
        markIfDragged(ev);
        setHovered(true);
      };
      row.onmouseout = () => setHovered(false);
      row.onmouseup = (ev: MouseEvent) => {
        markIfDragged(ev);
        if (draggedAfterOpen && (ev.button === 0 || ev.button === 2)) {
          activateRow(ev);
        }
      };
      row.onclick = activateRow;
    }
    menu.appendChild(row);
  }
  document.body.appendChild(menu);
}

export function installTextContextMenu(): void {
  if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') {
    return;
  }
  const handleTrigger = (ev: MouseEvent) => {
    const now = Date.now();
    if (now - lastContextMenuAtMs < MENU_DEDUP_WINDOW_MS) {
      return;
    }
    const rawTarget = ev.target as HTMLElement | null;
    if (!rawTarget || shouldSkipCustomAppSurface(rawTarget)) {
      return;
    }
    const editable = isEditableField(rawTarget)
      ? rawTarget
      : (typeof rawTarget.closest === 'function'
          ? (rawTarget.closest('input, textarea') as HTMLInputElement | HTMLTextAreaElement | null)
          : null);
    const actions = editable && isEditableField(editable)
      ? buildEditableActions(editable)
      : buildContentActions(rawTarget);
    if (actions.length === 0) {
      return;
    }
    lastContextMenuAtMs = now;
    ev.preventDefault();
    ev.stopPropagation();
    openTextMenuAt(ev.clientX, ev.clientY, actions);
  };

  document.addEventListener('contextmenu', evt => handleTrigger(evt as MouseEvent), true);
  document.addEventListener(
    'mouseup',
    evt => {
      const me = evt as MouseEvent;
      if (me.button === 2) {
        const tgt = me.target as HTMLElement | null;
        if (tgt && typeof tgt.closest === 'function' && tgt.closest(`#${TEXT_MENU_ID}`)) {
          return;
        }
        handleTrigger(me);
      }
    },
    true
  );
  document.addEventListener('mousedown', evt => {
    const t = evt.target as HTMLElement | null;
    if (!t || (typeof t.closest === 'function' && !t.closest(`#${TEXT_MENU_ID}`))) {
      dismissTextContextMenu();
    }
  });
  document.addEventListener('keydown', evt => {
    const ke = evt as KeyboardEvent;
    if (ke.key === 'Escape' || ke.key === 'Esc') {
      dismissTextContextMenu();
    }
  });
}
