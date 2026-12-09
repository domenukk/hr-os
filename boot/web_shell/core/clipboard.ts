/**
 * HR-OS System Clipboard Manager
 * ==============================
 * Centralized clipboard subsystem for cross-app copy, cut, and paste
 * operations across input fields, textareas, code editors, and terminals.
 */

import { hasLiveKernelGateway } from './surface';

const CLIPBOARD_GATEWAY_URL = 'http://10.0.2.2:18080/api/clipboard';
let hostClipboardSeq = 0;

export interface ClipboardCursorAdapter {
  line: number;
  col: number;
  pushUndo: (currentText: string) => void;
  insertText: (source: string, snippet: string) => string;
  clampToSource: (source: string) => void;
}

export class ClipboardManager {
  private static clipText: string = '';

  public static getText(): string {
    if (
      !ClipboardManager.clipText &&
      typeof window !== 'undefined' &&
      typeof window.__hros_clipboard === 'string' &&
      window.__hros_clipboard.length > 0
    ) {
      ClipboardManager.clipText = window.__hros_clipboard;
    }
    return ClipboardManager.clipText;
  }

  public static async readTextAsync(): Promise<string> {
    if (typeof navigator !== 'undefined' && navigator?.clipboard?.readText) {
      try {
        const hostText = await navigator.clipboard.readText();
        if (typeof hostText === 'string' && hostText.length > 0) {
          ClipboardManager.clipText = hostText;
          if (typeof window !== 'undefined') window.__hros_clipboard = hostText;
          return hostText;
        }
      } catch (err) {
        console.debug('[ClipboardManager] Browser clipboard read skipped:', err);
      }
    }
    return ClipboardManager.getText();
  }

  public static async syncFromHostAsync(): Promise<string> {
    if (!hasLiveKernelGateway() || typeof fetch !== 'function') {
      return ClipboardManager.getText();
    }
    try {
      const res = await fetch(CLIPBOARD_GATEWAY_URL);
      if (res && res.ok) {
        const parsed = (await res.json()) as { text?: unknown };
        if (typeof parsed.text === 'string' && parsed.text.length > 0) {
          ClipboardManager.setText(parsed.text, false);
          return parsed.text;
        }
      }
    } catch (err) {
      console.debug('[ClipboardManager] Host gateway clipboard sync skipped:', err);
    }
    return ClipboardManager.getText();
  }

  public static setText(text: string, syncToHost: boolean = true): void {
    ClipboardManager.clipText = text;
    if (typeof window !== 'undefined') {
      window.__hros_clipboard = text;
      if (syncToHost && hasLiveKernelGateway() && typeof Image !== 'undefined') {
        hostClipboardSeq += 1;
        const beacon = new Image();
        beacon.src = `${CLIPBOARD_GATEWAY_URL}?set=${encodeURIComponent(text)}&s=${hostClipboardSeq}`;
      }
      try {
        if (typeof navigator !== 'undefined' && navigator?.clipboard?.writeText) {
          navigator.clipboard.writeText(text).catch((err) => {
            console.debug('[ClipboardManager] Browser clipboard write deferred:', err);
          });
        }
      } catch (err) {
        console.debug('[ClipboardManager] Embedder sandbox clipboard restriction:', err);
      }
      if (typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
        window.dispatchEvent(new CustomEvent('hr:clipboard-update', { detail: { text } }));
      }
    }
  }

  public static copyFromEditor(
    textarea: HTMLTextAreaElement,
    cursor?: ClipboardCursorAdapter,
    fallbackFullBuffer: boolean = false
  ): string {
    const start = typeof textarea.selectionStart === 'number' ? textarea.selectionStart : 0;
    const end = typeof textarea.selectionEnd === 'number' ? textarea.selectionEnd : 0;
    let selected = '';
    if (end > start) {
      selected = textarea.value.slice(start, end);
    } else if (typeof window !== 'undefined' && typeof window.getSelection === 'function') {
      selected = window.getSelection()?.toString() || '';
    }
    if (!selected && cursor && !fallbackFullBuffer) {
      const lines = (textarea.value || '').split('\n');
      const idx = Math.max(0, Math.min(lines.length - 1, cursor.line - 1));
      selected = lines[idx] ?? '';
    } else if (!selected && fallbackFullBuffer) {
      selected = textarea.value || '';
    }
    if (selected.length > 0) {
      ClipboardManager.setText(selected);
    }
    return selected;
  }

  public static cutFromEditor(textarea: HTMLTextAreaElement, cursor?: ClipboardCursorAdapter): string {
    const start = typeof textarea.selectionStart === 'number' ? textarea.selectionStart : 0;
    const end = typeof textarea.selectionEnd === 'number' ? textarea.selectionEnd : 0;
    if (end > start) {
      const selected = textarea.value.slice(start, end);
      cursor?.pushUndo(textarea.value);
      ClipboardManager.setText(selected);
      textarea.value = textarea.value.slice(0, start) + textarea.value.slice(end);
      textarea.selectionStart = textarea.selectionEnd = start;
      cursor?.clampToSource(textarea.value);
      textarea.dispatchEvent?.(new Event('input', { bubbles: true }));
      return selected;
    }
    if (cursor) {
      const src = textarea.value || '';
      const lines = src.split('\n');
      const idx = Math.max(0, Math.min(lines.length - 1, cursor.line - 1));
      const cutLine = lines[idx] ?? '';
      if (cutLine.length === 0 && lines.length <= 1) return '';
      cursor.pushUndo(src);
      ClipboardManager.setText(cutLine);
      if (lines.length === 1) {
        lines[0] = '';
      } else {
        lines.splice(idx, 1);
      }
      textarea.value = lines.join('\n');
      cursor.col = 1;
      cursor.clampToSource(textarea.value);
      textarea.dispatchEvent?.(new Event('input', { bubbles: true }));
      return cutLine;
    }
    return '';
  }

  public static pasteIntoEditor(textarea: HTMLTextAreaElement, cursor?: ClipboardCursorAdapter): string {
    const text = ClipboardManager.getText();
    if (!text) return '';
    const isTextareaActive = typeof document !== 'undefined' && document.activeElement === textarea;
    const hasSel =
      typeof textarea.selectionStart === 'number' &&
      typeof textarea.selectionEnd === 'number' &&
      (isTextareaActive || textarea.selectionEnd > textarea.selectionStart);
    if (hasSel || !cursor) {
      const val = textarea.value || '';
      const start = typeof textarea.selectionStart === 'number' ? textarea.selectionStart : val.length;
      const end = typeof textarea.selectionEnd === 'number' ? textarea.selectionEnd : start;
      cursor?.pushUndo(val);
      textarea.value = val.slice(0, start) + text + val.slice(end);
      const nextPos = start + text.length;
      textarea.selectionStart = nextPos;
      textarea.selectionEnd = nextPos;
      cursor?.clampToSource(textarea.value);
    } else {
      textarea.value = cursor.insertText(textarea.value || '', text);
    }
    textarea.dispatchEvent?.(new Event('input', { bubbles: true }));
    return text;
  }

  public static copySelection(): string {
    let selectedText = '';
    if (typeof document === 'undefined') return '';
    const activeEl = document.activeElement as HTMLElement | null;
    if (activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA')) {
      const inputEl = activeEl as HTMLInputElement | HTMLTextAreaElement;
      const start = inputEl.selectionStart ?? 0;
      const end = inputEl.selectionEnd ?? 0;
      if (start !== end) {
        selectedText = inputEl.value.substring(start, end);
      }
    }
    if (!selectedText && typeof document !== 'undefined' && typeof document.querySelectorAll === 'function') {
      const marks = Array.from(document.querySelectorAll('mark.hros-text-sel'));
      if (marks.length > 0) {
        selectedText = marks.map(m => m.textContent || '').join('');
      } else {
        const blocks = Array.from(document.querySelectorAll('.hros-block-sel'));
        if (blocks.length > 0) {
          selectedText = blocks.map(b => (b.textContent || '').trim()).filter(Boolean).join('\n');
        }
      }
    }
    if (!selectedText && typeof window !== 'undefined' && typeof window.getSelection === 'function') {
      const sel = window.getSelection();
      if (sel) selectedText = sel.toString();
    }
    if (selectedText) {
      ClipboardManager.setText(selectedText);
    }
    return selectedText;
  }

  public static cutSelection(): string {
    if (typeof document === 'undefined') return '';
    const activeEl = document.activeElement as HTMLElement | null;
    if (activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA')) {
      const inputEl = activeEl as HTMLInputElement | HTMLTextAreaElement;
      const start = inputEl.selectionStart ?? 0;
      const end = inputEl.selectionEnd ?? 0;
      if (start !== end) {
        const selectedText = inputEl.value.substring(start, end);
        ClipboardManager.setText(selectedText);
        inputEl.value = inputEl.value.substring(0, start) + inputEl.value.substring(end);
        inputEl.selectionStart = inputEl.selectionEnd = start;
        inputEl.dispatchEvent(new Event('input', { bubbles: true }));
        return selectedText;
      }
    }
    return '';
  }

  public static pasteSelection(): boolean {
    const text = ClipboardManager.getText();
    if (!text || typeof document === 'undefined') return false;
    const activeEl = document.activeElement as HTMLElement | null;
    if (activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA')) {
      const inputEl = activeEl as HTMLInputElement | HTMLTextAreaElement;
      const start = inputEl.selectionStart ?? inputEl.value.length;
      const end = inputEl.selectionEnd ?? inputEl.value.length;
      inputEl.value = inputEl.value.substring(0, start) + text + inputEl.value.substring(end);
      inputEl.selectionStart = inputEl.selectionEnd = start + text.length;
      inputEl.dispatchEvent(new Event('input', { bubbles: true }));
      return true;
    }
    return false;
  }

  public static selectAllActive(): boolean {
    if (typeof document === 'undefined') return false;
    const activeEl = document.activeElement as HTMLElement | null;
    if (activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA')) {
      const inputEl = activeEl as HTMLInputElement | HTMLTextAreaElement;
      if (typeof inputEl.select === 'function') {
        inputEl.select();
        return true;
      }
      if (typeof inputEl.setSelectionRange === 'function') {
        inputEl.setSelectionRange(0, (inputEl.value || '').length);
        return true;
      }
    }
    return false;
  }

  public static handleKeyEvent(e: KeyboardEvent): boolean {
    if (!e.ctrlKey || e.altKey || e.shiftKey) return false;
    const key = e.key?.toLowerCase() || '';
    if (key === 'a') {
      if (ClipboardManager.selectAllActive()) {
        e.preventDefault();
        e.stopPropagation();
        return true;
      }
    } else if (key === 'c') {
      const copied = ClipboardManager.copySelection();
      return copied.length > 0;
    } else if (key === 'x') {
      const cut = ClipboardManager.cutSelection();
      if (cut.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        return true;
      }
    } else if (key === 'v') {
      if (ClipboardManager.pasteSelection()) {
        e.preventDefault();
        e.stopPropagation();
        return true;
      }
    }
    return false;
  }
}

if (typeof window !== 'undefined') {
  window.ClipboardManager = ClipboardManager;
  window.__hros_clipboard_get = () => ClipboardManager.getText();
  window.__hros_clipboard_set = (t: string) => ClipboardManager.setText(t);
}
