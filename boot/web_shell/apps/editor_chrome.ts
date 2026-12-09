/**
 * HR-OS HR-Code 6.0 IDE Workbench Chrome, 2D Cursor Buffer & Sample Projects
 * ==========================================================================
 * Extracted from editor.ts to keep application modules modular and well under 900 lines.
 */

import { AppId, WindowManagerInterface } from '../core/types';
import { isStandardRgbBrowser } from '../core/surface';
import { ClipboardManager } from '../core/clipboard';
import { HrAppPackage } from '../core/hr_sdk';
import {
  CodeSelectionRange,
  EXTRA_SAMPLE_HR_APPS,
  HR_EQ_OPERATOR,
  HR_NEQ_OPERATOR,
  HrOutlineInfo,
  escapeHtmlFast,
  extractHrOutline,
  renderNumberedCodeHtml,
} from '../core/hr_syntax';
import {
  HR_DEBUG_ENGINE,
  VS6_SVG_ICONS,
  VS6_THEME_CONSTANTS,
  createDefaultVsFormModel,
} from '../core/hr_debugger';
import {
  renderVs6FormDesignerHtml,
  renderVs6PropertiesHtml,
} from './editor_designer';
import { HrSmartEditSession } from './editor_hr_smart_edit';

export { HR_EQ_OPERATOR, HR_NEQ_OPERATOR };

export interface EditorBufferSnapshot {
  text: string;
  line: number;
  col: number;
}

export class EditorCursor2DController {
  public line: number = 1;
  public col: number = 1;
  public filePath: string = '';
  public selAnchorLine: number | null = null;
  public selAnchorCol: number | null = null;
  private readonly undoStack: EditorBufferSnapshot[] = [];
  private readonly redoStack: EditorBufferSnapshot[] = [];
  private readonly smartEdit = new HrSmartEditSession();

  public clearSelection(): void {
    this.selAnchorLine = null;
    this.selAnchorCol = null;
  }

  public getNormalizedSelection(): CodeSelectionRange | null {
    if (this.selAnchorLine === null || this.selAnchorCol === null) return null;
    if (this.selAnchorLine === this.line && this.selAnchorCol === this.col) return null;
    if (
      this.selAnchorLine < this.line ||
      (this.selAnchorLine === this.line && this.selAnchorCol < this.col)
    ) {
      return {
        startLine: this.selAnchorLine,
        startCol: this.selAnchorCol,
        endLine: this.line,
        endCol: this.col,
      };
    }
    return {
      startLine: this.line,
      startCol: this.col,
      endLine: this.selAnchorLine,
      endCol: this.selAnchorCol,
    };
  }

  public getSelectedText(source: string): string {
    const sel = this.getNormalizedSelection();
    if (!sel) return '';
    const lines = (source || '').split('\n');
    if (sel.startLine === sel.endLine) {
      return (lines[sel.startLine - 1] || '').slice(sel.startCol - 1, sel.endCol - 1);
    }
    const out: string[] = [];
    out.push((lines[sel.startLine - 1] || '').slice(sel.startCol - 1));
    for (let ln = sel.startLine + 1; ln < sel.endLine; ln++) {
      out.push(lines[ln - 1] || '');
    }
    out.push((lines[sel.endLine - 1] || '').slice(0, sel.endCol - 1));
    return out.join('\n');
  }

  public deleteSelection(source: string): string {
    const sel = this.getNormalizedSelection();
    if (!sel) return source;
    this.pushUndo(source);
    const lines = (source || '').split('\n');
    const head = (lines[sel.startLine - 1] || '').slice(0, sel.startCol - 1);
    const tail = (lines[sel.endLine - 1] || '').slice(sel.endCol - 1);
    lines.splice(sel.startLine - 1, sel.endLine - sel.startLine + 1, head + tail);
    this.line = sel.startLine;
    this.col = sel.startCol;
    this.clearSelection();
    return lines.join('\n');
  }

  public clampToSource(source: string): void {
    const lines = (source || '').split('\n');
    this.line = Math.max(1, Math.min(lines.length, this.line));
    const lineLen = (lines[this.line - 1] || '').length;
    this.col = Math.max(1, Math.min(lineLen + 1, this.col));
  }

  public syncFromTextareaSelection(textarea: HTMLTextAreaElement): void {
    const val = textarea.value || '';
    const selStart = Math.max(0, Math.min(val.length, textarea.selectionStart || 0));
    const prefixLines = val.slice(0, selStart).split('\n');
    this.line = Math.max(1, prefixLines.length);
    this.col = (prefixLines[prefixLines.length - 1] || '').length + 1;
    this.clampToSource(val);
  }

  public toCharOffset(source: string): number {
    const lines = (source || '').split('\n');
    this.clampToSource(source);
    let offset = 0;
    for (let i = 0; i < this.line - 1; i++) {
      offset += (lines[i] || '').length + 1;
    }
    return Math.min((source || '').length, offset + Math.max(0, this.col - 1));
  }

  public pushUndo(currentText: string): void {
    const top = this.undoStack[this.undoStack.length - 1];
    if (top && top.text === currentText) return;
    this.undoStack.push({ text: currentText, line: this.line, col: this.col });
    this.redoStack.length = 0;
  }

  public undo(currentText: string): string | null {
    this.smartEdit.clear();
    const prev = this.undoStack.pop();
    if (!prev) return null;
    this.redoStack.push({ text: currentText, line: this.line, col: this.col });
    this.line = prev.line;
    this.col = prev.col;
    this.clampToSource(prev.text);
    return prev.text;
  }

  public redo(currentText: string): string | null {
    this.smartEdit.clear();
    const next = this.redoStack.pop();
    if (!next) return null;
    this.undoStack.push({ text: currentText, line: this.line, col: this.col });
    this.line = next.line;
    this.col = next.col;
    this.clampToSource(next.text);
    return next.text;
  }

  public insertText(source: string, snippet: string): string {
    this.pushUndo(source);
    const lines = (source || '').split('\n');
    this.clampToSource(source);
    const curLine = lines[this.line - 1] || '';
    const before = curLine.slice(0, this.col - 1);
    const after = curLine.slice(this.col - 1);
    const parts = snippet.split('\n');
    if (parts.length === 1) {
      lines[this.line - 1] = before + parts[0] + after;
      this.col += parts[0].length;
    } else {
      const replacement = [
        before + parts[0],
        ...parts.slice(1, -1),
        parts[parts.length - 1] + after,
      ];
      lines.splice(this.line - 1, 1, ...replacement);
      this.line += parts.length - 1;
      this.col = parts[parts.length - 1].length + 1;
    }
    return lines.join('\n');
  }

  public handleEditKey(
    key: string,
    source: string
  ): { handled: boolean; updatedText: string; mutated: boolean } {
    if (
      key !== 'Enter' &&
      key !== 'Backspace' &&
      key !== ' '
    ) {
      this.smartEdit.clear();
    }
    const lines = (source || '').split('\n');
    this.clampToSource(source);
    const cur = lines[this.line - 1] || '';
    const idx = this.col - 1;

    if (key === 'ArrowLeft') {
      if (this.col > 1) {
        this.col--;
      } else if (this.line > 1) {
        this.line--;
        this.col = (lines[this.line - 1] || '').length + 1;
      }
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'ArrowRight') {
      if (this.col <= cur.length) {
        this.col++;
      } else if (this.line < lines.length) {
        this.line++;
        this.col = 1;
      }
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'ArrowUp') {
      this.line = Math.max(1, this.line - 1);
      this.col = Math.min(this.col, (lines[this.line - 1] || '').length + 1);
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'ArrowDown') {
      this.line = Math.min(lines.length, this.line + 1);
      this.col = Math.min(this.col, (lines[this.line - 1] || '').length + 1);
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'PageUp') {
      this.line = Math.max(1, this.line - 12);
      this.col = Math.min(this.col, (lines[this.line - 1] || '').length + 1);
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'PageDown') {
      this.line = Math.min(lines.length, this.line + 12);
      this.col = Math.min(this.col, (lines[this.line - 1] || '').length + 1);
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'Home') {
      const firstNonSpace = cur.search(/\S/);
      const smartCol = firstNonSpace === -1 ? 1 : firstNonSpace + 1;
      this.col = this.col === smartCol ? 1 : smartCol;
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'End') {
      this.col = cur.length + 1;
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'Insert') {
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'Tab') {
      this.smartEdit.clear();
      return { handled: true, updatedText: this.insertText(source, '  '), mutated: true };
    }
    if (key === 'Enter') {
      const smartEnter = this.smartEdit.trySmartEnter(source, this.line, this.col, this.filePath);
      if (smartEnter) {
        this.pushUndo(source);
        this.line = smartEnter.nextLine;
        this.col = smartEnter.nextCol;
        return { handled: true, updatedText: smartEnter.updatedText, mutated: true };
      }
      this.pushUndo(source);
      const before = cur.slice(0, idx);
      const after = cur.slice(idx);
      const indentMatch = /^(\s*)/.exec(before);
      const baseIndent = indentMatch ? indentMatch[1] : '';
      const trimmedBefore = before.trimEnd();
      const extraIndent =
        trimmedBefore.endsWith('{uwu}') || trimmedBefore.endsWith('{') ? '  ' : '';
      const nextIndent = baseIndent + extraIndent;
      lines.splice(this.line - 1, 1, before, nextIndent + after);
      this.line++;
      this.col = nextIndent.length + 1;
      return { handled: true, updatedText: lines.join('\n'), mutated: true };
    }
    if (key === 'Backspace') {
      const smartBs = this.smartEdit.trySmartBackspace(source, this.line, this.col, this.filePath);
      if (smartBs) {
        this.pushUndo(source);
        this.line = smartBs.nextLine;
        this.col = smartBs.nextCol;
        return { handled: true, updatedText: smartBs.updatedText, mutated: true };
      }
      if (idx > 0) {
        this.pushUndo(source);
        lines[this.line - 1] = cur.slice(0, idx - 1) + cur.slice(idx);
        this.col--;
        return { handled: true, updatedText: lines.join('\n'), mutated: true };
      }
      if (this.line > 1) {
        this.pushUndo(source);
        const prevLine = lines[this.line - 2] || '';
        this.col = prevLine.length + 1;
        lines.splice(this.line - 2, 2, prevLine + cur);
        this.line--;
        return { handled: true, updatedText: lines.join('\n'), mutated: true };
      }
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === 'Delete') {
      this.smartEdit.clear();
      if (idx < cur.length) {
        this.pushUndo(source);
        lines[this.line - 1] = cur.slice(0, idx) + cur.slice(idx + 1);
        return { handled: true, updatedText: lines.join('\n'), mutated: true };
      }
      if (this.line < lines.length) {
        this.pushUndo(source);
        const nextLine = lines[this.line] || '';
        lines.splice(this.line - 1, 2, cur + nextLine);
        return { handled: true, updatedText: lines.join('\n'), mutated: true };
      }
      return { handled: true, updatedText: source, mutated: false };
    }
    if (key === ' ') {
      const smartSp = this.smartEdit.trySmartSpace(source, this.line, this.col, this.filePath);
      if (smartSp) {
        this.pushUndo(source);
        this.line = smartSp.nextLine;
        this.col = smartSp.nextCol;
        return { handled: true, updatedText: smartSp.updatedText, mutated: true };
      }
      return { handled: true, updatedText: this.insertText(source, ' '), mutated: true };
    }
    if (key && key.length === 1) {
      this.smartEdit.clear();
      return { handled: true, updatedText: this.insertText(source, key), mutated: true };
    }
    return { handled: false, updatedText: source, mutated: false };
  }
}

export const SAMPLE_HR_APPS = {
  counter: EXTRA_SAMPLE_HR_APPS.counter,
  directory: EXTRA_SAMPLE_HR_APPS.directory,
  dashboard: EXTRA_SAMPLE_HR_APPS.dashboard,
  notes: EXTRA_SAMPLE_HR_APPS.notes,
  typescript: `// Welcome to HR-Code 6.0 TypeScript Scratchpad
function greet(user: string): string {
    return \`Hello, \${user}! Everything is HTML, CSS, and TypeScript!\`;
}

export const greetingMessage: string = greet("world");
`,
  synth: EXTRA_SAMPLE_HR_APPS.synth,
  pixel: EXTRA_SAMPLE_HR_APPS.pixel,
};

export function renderEditorHtml(initCode: string = SAMPLE_HR_APPS.counter): string {
  const formModel = createDefaultVsFormModel();
  const bkptSet = new Set<number>(HR_DEBUG_ENGINE.getBreakpoints());
  const pausedLine = HR_DEBUG_ENGINE.getCurrentLine();
  const highlightedHtml = renderNumberedCodeHtml(initCode, 1, bkptSet, pausedLine, undefined, 1);
  const outline = extractHrOutline(initCode);
  const formDesignerHtml = renderVs6FormDesignerHtml(formModel);
  const propsHtml = renderVs6PropertiesHtml(formModel);
  const bevelBtn =
    'background-color:#d4d0c8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #808080;border-bottom:1px solid #808080;padding:1px 3px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:2px;font-size:10px;color:#000000;flex-shrink:0;';

  return `
    <div class="editor-container" style="position:relative;width:100%;height:100%;display:flex;flex-direction:column;background-color:#ece9d8;border:1px solid #7f9db9;border-radius:0;box-shadow:none;box-sizing:border-box;color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;">
      <style>#ed-syntax-view{scrollbar-width:none;-ms-overflow-style:none;}#ed-syntax-view::-webkit-scrollbar{width:0;height:6px;}</style>
      
      <!-- HR-Code 6.0 Menu Bar -->
      <div class="xp-menubar" style="width:100%;flex:0 0 20px;height:20px;background-color:#ece9d8;border-bottom:1px solid #aca899;padding:2px 6px;display:flex;justify-content:space-between;align-items:center;color:#000000;font-size:10.5px;box-sizing:border-box;user-select:none;">
        <div style="display:flex;gap:10px;align-items:center;">
          <span class="vs6-icon-host" style="display:inline-flex;align-items:center;background-color:#ece9d8;">${VS6_SVG_ICONS.ideLogo}</span>
          <span data-ed-menu="file" style="cursor:pointer;padding:0 2px;"><u>F</u>ile</span>
          <span data-ed-menu="edit" style="cursor:pointer;padding:0 2px;"><u>E</u>dit</span>
          <span data-ed-menu="view" style="cursor:pointer;padding:0 2px;"><u>V</u>iew</span>
          <span data-ed-menu="project" style="cursor:pointer;padding:0 2px;"><u>P</u>roject</span>
          <span data-ed-menu="format" style="cursor:pointer;padding:0 2px;">F<u>o</u>rmat</span>
          <span data-ed-menu="debug" style="cursor:pointer;padding:0 2px;"><u>D</u>ebug</span>
          <span data-ed-menu="run" style="cursor:pointer;padding:0 2px;"><u>R</u>un</span>
          <span data-ed-menu="help" style="cursor:pointer;padding:0 2px;"><u>H</u>elp</span>
        </div>
        <div style="display:flex;align-items:center;gap:6px;">
          <span id="ed-debug-mode-badge" style="color:#475569;font-size:9.5px;font-weight:bold;padding:0 4px;">[design]</span>
          <span id="ed-outline-badge" style="font-size:9.5px;color:#1e3a8a;font-family:monospace;font-weight:bold;">app ${escapeHtmlFast(outline.appId)} (${outline.lineCount}L)</span>
        </div>
      </div>
      <div id="ed-menubar-dropdown" style="display:none;position:absolute;top:20px;left:18px;min-width:168px;background-color:#ffffff;border:1px solid #808080;padding:2px;z-index:80;font-size:10.5px;color:#000000;"></div>

      <!-- HR-Code 6.0 Standard & Debug SVG Toolbar -->
      <div class="editor-toolbar" style="width:100%;flex:0 0 26px;height:26px;background-color:#d4d0c8;border-top:1px solid #ffffff;border-bottom:1px solid #808080;padding:2px 3px;display:flex;align-items:center;gap:1px;flex-wrap:nowrap;box-sizing:border-box;overflow:hidden;">
        <button class="ed-btn" id="ed-new" title="New HR Project (Ctrl+N)" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.newForm}</button>
        <button class="ed-btn" id="ed-open" title="Open File from Disk (C: / E: / Home) (Ctrl+O)" aria-label="Open" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.openFile}</button>
        <button class="ed-btn" id="ed-save" title="Save File to ExFAT Disk (Ctrl+S)" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.saveDisk}</button>
        <button class="ed-btn" id="ed-usb-export-btn" title="Export Shareable .hrapp to USB Stick (E:) &amp; Web Hub" style="${bevelBtn}height:20px;padding:0 3px;">${VS6_SVG_ICONS.usbStick}<span>USB</span></button>
        <button class="ed-btn" id="ed-format-btn" title="Format HR-Lang Source via Rust AST Formatter" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.formatCode}</button>
        <div style="height:16px;width:1px;background:#808080;margin:0 1px;flex-shrink:0;"></div>
        <button class="ed-btn" id="ed-view-form-btn" title="View Visual Form Designer (Form1.frm)" style="${bevelBtn}height:20px;padding:0 3px;background-color:#ffffff;font-weight:bold;">${VS6_SVG_ICONS.viewForm}<span>Form</span></button>
        <button class="ed-btn" id="ed-view-code-btn" title="View HR-Lang Code-Behind (hr_counter.hr)" style="${bevelBtn}height:20px;padding:0 3px;">${VS6_SVG_ICONS.viewCode}<span>Code</span></button>
        <div style="height:16px;width:1px;background:#808080;margin:0 1px;flex-shrink:0;"></div>
        <button class="ed-btn" id="ed-run-btn" title="Start / Continue Debugging (F5)" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.playStart}</button>
        <button class="ed-btn" id="ed-pause-btn" title="Break at HR-Lang Handler" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.pauseBreak}</button>
        <button class="ed-btn" id="ed-stop-btn" title="End Debugging" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.stopEnd}</button>
        <button class="ed-btn" id="ed-bkpt-btn" title="Toggle HR-Lang Breakpoint on Active Line (F9)" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.breakpointHand}</button>
        <button class="ed-btn" id="ed-step-over-btn" title="Step Over HR-Lang Statement (F10)" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.stepOver}</button>
        <button class="ed-btn" id="ed-step-into-btn" title="Step Into HR-Lang Function (F11)" style="${bevelBtn}width:20px;height:20px;padding:0;">${VS6_SVG_ICONS.stepInto}</button>
        <div style="height:16px;width:1px;background:#808080;margin:0 1px;flex-shrink:0;"></div>
        <select id="ed-template-select" style="background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-size:9.5px;padding:1px 2px;max-width:82px;flex-shrink:1;">
          <option value="counter">HR Counter</option>
          <option value="directory">Staff Dir</option>
          <option value="dashboard">Gauges</option>
          <option value="synth">Synth Studio</option>
          <option value="pixel">Pixel Studio</option>
          <option value="notes">HR Notes</option>
          <option value="typescript">TypeScript</option>
        </select>
        <button class="ed-btn" id="ed-compile-btn" title="Verify Types, Consent, Borrows &amp; Emit .wasm (Ctrl+B)" aria-label="Compile" style="${bevelBtn}height:20px;padding:0 4px;color:#003399;font-weight:bold;">${VS6_SVG_ICONS.compileCheck}<span>Build</span></button>
        <button class="ed-btn" id="ed-deploy-btn" title="Build &amp; Deploy .hrapp to Desktop, ExFAT (C:) &amp; USB (E:) (Ctrl+D)" style="${bevelBtn}padding:1px 4px;background-color:#000080;color:#ffffff;font-weight:bold;">${VS6_SVG_ICONS.exportPackage}<span>Deploy</span></button>
      </div>

      <!-- Code-Behind Navigation & Syntax Bar (shown in Code view) -->
      <div class="editor-subbar" style="width:100%;flex:0 0 21px;height:21px;background-color:#e4e0d8;border-bottom:1px solid #808080;padding:1px 4px;display:none;align-items:center;justify-content:space-between;gap:3px;box-sizing:border-box;">
        <div style="display:flex;align-items:center;gap:3px;">
          <span title="Jump to control event handler in code-behind" style="font-size:9.5px;color:#334155;font-weight:bold;">Object:</span>
          <select id="vs6-obj-select" title="Select a form control to jump to its HR-Lang event handler" style="background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-size:9.5px;width:96px;">
            <option value="CommandInc">CommandInc</option>
            <option value="CommandDec">CommandDec</option>
            <option value="CommandReset">CommandReset</option>
            <option value="CommandSaveVfs">CommandSaveVfs</option>
            <option value="Form1">(Form1)</option>
          </select>
          <span title="Event handler procedure to open or generate" style="font-size:9.5px;color:#334155;font-weight:bold;">Event:</span>
          <select id="vs6-proc-select" title="Select event procedure (Click, DblClick, Load)" style="background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-size:9.5px;width:64px;">
            <option value="Click">Click</option>
            <option value="DblClick">DblClick</option>
            <option value="Load">Load</option>
          </select>
        </div>
        <div style="display:flex;align-items:center;gap:2px;">
          <select id="ed-exfat-select" style="display:none;">
            <option value="/mnt/exfat/Form1.frm">C:\\Form1.frm</option>
            <option value="/mnt/exfat/hr_counter.hr">C:\\hr_counter.hr</option>
            <option value="/mnt/usb/hr_counter.hrapp">E:\\hr_counter.hrapp (USB)</option>
            <option value="/mnt/exfat/hr_staff.hr">C:\\hr_staff.hr</option>
            <option value="/mnt/exfat/hr_synth.hr">C:\\hr_synth.hr</option>
            <option value="/mnt/exfat/hr_pixel.hr">C:\\hr_pixel.hr</option>
            <option value="/apps/hr_counter.hrapp">/apps/hr_counter.hrapp</option>
          </select>
          <button id="ed-close-file" title="Close Active File (Ctrl+W)" aria-label="Close File" style="${bevelBtn}width:18px;height:17px;padding:0;color:#475569;">${VS6_SVG_ICONS.closeX}</button>
          <span id="ed-active-file" style="display:none;">/mnt/exfat/hr_counter.hr</span>
          <button id="ed-insert-eq-btn" title="Insert HR-Lang Equality Operator (==)" style="${bevelBtn}padding:0 3px;color:#334155;font-weight:bold;font-family:DejaVu Sans Mono,monospace;">==</button>
          <button id="ed-insert-neq-btn" title="Insert HR-Lang Inequality Operator (!=)" style="${bevelBtn}padding:0 3px;color:#334155;font-weight:bold;font-family:DejaVu Sans Mono,monospace;">!=</button>
          <button id="ed-complete-btn" title="Autocomplete (Ctrl+Space)" aria-label="Autocomplete" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.autoSpark}</button>
          <button class="ed-snip-btn" data-snip="fn_cook" title="Insert cook function snippet" aria-label="Insert function" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.addFn}</button>
          <button id="ed-find-btn" title="Find in File (Ctrl+F)" aria-label="Find" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.findGlass}</button>
          <button id="ed-mode-btn" title="Toggle Syntax View vs Raw Textarea Editor" aria-label="Toggle Raw Mode" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.rawToggle}</button>
        </div>
      </div>

      <!-- Inline Find Bar (Ctrl+F) -->
      <div id="ed-find-bar" style="display:none;width:100%;flex:0 0 22px;height:22px;background-color:#fefce8;border-bottom:1px solid #ca8a04;padding:1px 6px;align-items:center;gap:4px;box-sizing:border-box;">
        <span style="display:inline-flex;align-items:center;color:#854d0e;" title="Find">${VS6_SVG_ICONS.findGlass}</span>
        <input id="ed-find-input" type="text" placeholder="Search symbol or line..." style="width:150px;background-color:#ffffff;border:1px solid #ca8a04;color:#0f172a;font-size:10px;padding:1px 4px;outline:none;" />
        <button id="ed-find-prev" title="Previous match" aria-label="Previous" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.chevronUp}</button>
        <button id="ed-find-next" title="Next match" aria-label="Next" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.chevronDown}</button>
        <span id="ed-find-count" style="font-size:9.5px;color:#713f12;font-variant-numeric:tabular-nums;">0 matches</span>
        <span style="flex:1;"></span>
        <button id="ed-find-close" title="Close Find bar" aria-label="Close" style="${bevelBtn}width:18px;height:17px;padding:0;color:#334155;">${VS6_SVG_ICONS.closeX}</button>
      </div>

      <!-- HR-Code 6.0 3-Column Docked Workbench (Toolbox | MDI Form/Code | Project & Properties) -->
      <div style="flex:1 1 0px;min-height:0;display:flex;width:100%;overflow:hidden;background-color:#d4d0c8;">
        <div id="vs6-toolbox" style="width:44px;flex:0 0 44px;background-color:#d4d0c8;border-right:1px solid #808080;padding:2px;display:flex;flex-direction:column;gap:2px;box-sizing:border-box;overflow-y:auto;">
          <div style="background-color:#000080;color:#ffffff;font-size:8.5px;font-weight:bold;text-align:center;padding:1px 0;">Tools</div>
          <div style="display:flex;flex-wrap:wrap;gap:2px;justify-content:center;">
            <button class="vs6-tool-btn" data-tool="pointer" title="Pointer Select" style="${bevelBtn}width:17px;height:17px;padding:0;background-color:#ffffff;">${VS6_SVG_ICONS.toolPointer}</button>
            <button class="vs6-tool-btn" data-tool="picture" title="Add PictureBox to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolPicture}</button>
            <button class="vs6-tool-btn" data-tool="label" title="Add Label to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolLabel}</button>
            <button class="vs6-tool-btn" data-tool="textbox" title="Add TextBox to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolTextBox}</button>
            <button class="vs6-tool-btn" data-tool="frame" title="Add Frame to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolFrame}</button>
            <button class="vs6-tool-btn" data-tool="button" title="Add CommandButton to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolButton}</button>
            <button class="vs6-tool-btn" data-tool="checkbox" title="Add CheckBox to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolCheckBox}</button>
            <button class="vs6-tool-btn" data-tool="option" title="Add OptionButton to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolOption}</button>
            <button class="vs6-tool-btn" data-tool="combobox" title="Add ComboBox to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolComboBox}</button>
            <button class="vs6-tool-btn" data-tool="listbox" title="Add ListBox to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolListBox}</button>
            <button class="vs6-tool-btn" data-tool="timer" title="Add Timer to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolTimer}</button>
            <button class="vs6-tool-btn" data-tool="counter" title="Add Counter Display to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolCounter}</button>
            <button class="vs6-tool-btn" data-tool="progress" title="Add Progress Gauge to Form1" style="${bevelBtn}width:17px;height:17px;padding:0;">${VS6_SVG_ICONS.toolGauge}</button>
          </div>
        </div>

        <div style="position:relative;flex:1 1 auto;min-height:0;display:flex;flex-direction:column;overflow:hidden;background-color:#ffffff;border:1px solid #808080;">
          <div id="ed-form-designer" style="position:absolute;left:0px;top:0px;display:block;visibility:visible;width:calc(100% - 15px);height:100%;overflow:auto;z-index:2;">${formDesignerHtml}</div>
          <div id="ed-syntax-view" class="editor-syntax-view" style="position:absolute;left:-3000px;top:-3000px;bottom:0px;display:block;visibility:visible;width:calc(100% - 15px);height:100%;background-color:#ffffff;box-sizing:border-box;font-family:DejaVu Sans Mono,monospace;font-size:11px;overflow-y:auto;overflow-x:auto;scrollbar-width:none;-ms-overflow-style:none;cursor:text;z-index:1;">${highlightedHtml}</div>
          <div id="ed-vscroll-rail" class="ed-vscroll" style="position:absolute;right:0px;top:0px;bottom:0px;width:15px;background-color:#ece9d8;border-left:1px solid #d4d0c8;display:flex;flex-direction:column;justify-content:space-between;user-select:none;z-index:4;box-sizing:border-box;">
            <div id="ed-scroll-up" title="Scroll Up" style="height:15px;background-color:#d4d0c8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #707070;border-bottom:1px solid #707070;display:flex;align-items:center;justify-content:center;font-size:8px;color:#000000;cursor:pointer;">&#9650;</div>
            <div id="ed-scroll-track" style="flex:1;position:relative;background-color:#f3f1e6;padding:1px;cursor:pointer;">
              <div id="ed-scroll-thumb" style="position:relative;top:0%;width:100%;height:16%;background-color:#c1d2ee;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;box-sizing:border-box;cursor:pointer;"></div>
            </div>
            <div id="ed-scroll-dn" title="Scroll Down" style="height:15px;background-color:#d4d0c8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #707070;border-bottom:1px solid #707070;display:flex;align-items:center;justify-content:center;font-size:8px;color:#000000;cursor:pointer;">&#9660;</div>
          </div>
          <pre id="ed-raw-backdrop" aria-hidden="true" style="position:absolute;left:-3000px;top:-3000px;display:block;visibility:visible;width:calc(100% - 15px);height:100%;margin:0;background-color:#ffffff;border:none;box-sizing:border-box;color:#0f172a;padding:6px 8px;font-family:DejaVu Sans Mono,monospace;font-size:11.5px;line-height:17px;white-space:pre;overflow:hidden;pointer-events:none;z-index:1;"></pre>
          <textarea class="editor-textarea" id="ed-code" spellcheck="false" style="position:absolute;left:-3000px;top:-3000px;display:block;visibility:visible;width:calc(100% - 15px);height:100%;background-color:#ffffff;border:none;box-sizing:border-box;color:#000000;padding:6px 8px;font-family:DejaVu Sans Mono,monospace;font-size:11.5px;line-height:17px;resize:none;outline:none;white-space:pre;overflow-wrap:normal;overflow:auto;scrollbar-width:none;-ms-overflow-style:none;z-index:1;">${escapeHtmlFast(initCode)}</textarea>
        </div>

        <div id="ed-dock-splitter" class="hros-splitter-ew" title="Drag to resize Project / Properties pane" style="width:4px;flex:0 0 4px;background-color:#d4d0c8;border-left:1px solid #808080;border-right:1px solid #ffffff;cursor:ew-resize;user-select:none;"></div>
        <div id="vs6-right-dock" style="width:154px;flex:0 0 154px;background-color:#d4d0c8;padding:2px;display:flex;flex-direction:column;gap:3px;box-sizing:border-box;overflow-y:auto;">
          <div style="background-color:#000080;color:#ffffff;font-size:9px;font-weight:bold;padding:1px 4px;">Project - ${VS6_THEME_CONSTANTS.PROJECT_NAME}</div>
          <div style="background-color:#ffffff;border:1px solid #808080;padding:2px 3px;font-size:9.5px;display:flex;flex-direction:column;gap:2px;">
            <div id="vs6-tree-form" class="vs6-icon-host" style="display:flex;align-items:center;gap:3px;cursor:pointer;color:#000080;font-weight:bold;background-color:#ffffff;">${VS6_SVG_ICONS.viewForm}<span>Form1.frm (UI)</span></div>
            <div id="vs6-tree-code" class="vs6-icon-host" style="display:flex;align-items:center;gap:3px;cursor:pointer;color:#334155;font-weight:bold;background-color:#ffffff;">${VS6_SVG_ICONS.viewCode}<span>Form1.hr (Code)</span></div>
            <div id="vs6-tree-usb" class="vs6-icon-host" style="display:flex;align-items:center;gap:3px;cursor:pointer;color:#475569;background-color:#ffffff;">${VS6_SVG_ICONS.usbStick}<span>USB Drive (E:)</span></div>
          </div>
          <div style="background-color:#000080;color:#ffffff;font-size:9px;font-weight:bold;padding:1px 4px;">Properties</div>
          <div id="vs6-props-container">${propsHtml}</div>
        </div>
      </div>
      
      <div id="ed-console-splitter" class="hros-splitter-ns" title="Drag to resize Output / Debugger / WASI console" style="width:100%;flex:0 0 4px;height:4px;background-color:#d4d0c8;border-top:1px solid #808080;border-bottom:1px solid #ffffff;cursor:ns-resize;user-select:none;"></div>
      <!-- Bottom Debugger, WASI & Build Output Console -->
      <div id="ed-console" style="width:100%;flex:0 0 116px;height:116px;max-height:280px;overflow:hidden;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_CHROME};padding:2px 5px 3px 5px;font-family:DejaVu Sans Mono,monospace;font-size:10px;color:${VS6_THEME_CONSTANTS.INK_PRIMARY};display:flex;flex-direction:column;box-sizing:border-box;">
        <div style="flex:0 0 19px;display:flex;justify-content:flex-start;align-items:center;margin-bottom:2px;white-space:nowrap;">
          <div style="display:flex;gap:2px;">
            <span id="ed-tab-logs" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_ACTIVE};color:#ffffff;padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_ACTIVE};font-family:DejaVu Sans,sans-serif;font-size:9px;font-weight:bold;">Output</span>
            <span id="ed-tab-locals" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};font-family:DejaVu Sans,sans-serif;font-size:9px;">Locals</span>
            <span id="ed-tab-stack" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};font-family:DejaVu Sans,sans-serif;font-size:9px;">Stack</span>
            <span id="ed-tab-immediate" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};font-family:DejaVu Sans,sans-serif;font-size:9px;">REPL</span>
            <span id="ed-tab-wasi" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};font-family:DejaVu Sans,sans-serif;font-size:9px;">WASI</span>
            <span id="ed-tab-ast" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};font-family:DejaVu Sans,sans-serif;font-size:9px;">AST / IR</span>
            <span id="ed-tab-pkg" style="cursor:pointer;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};padding:1px 6px;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};font-family:DejaVu Sans,sans-serif;font-size:9px;">Package</span>
          </div>
        </div>
        <div id="ed-log-lines" style="background-color:#ffffff;border-top:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};border-left:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;padding:2px 5px;color:${VS6_THEME_CONSTANTS.INK_PRIMARY};flex:1 1 auto;min-height:0;overflow-y:auto;overflow-x:hidden;line-height:15px;box-sizing:border-box;"></div>
      </div>

      <!-- Status Bar -->
      <div style="width:100%;flex:0 0 18px;height:18px;background-color:#ece9d8;border-top:1px solid #aca899;padding:1px 6px;display:flex;align-items:center;justify-content:space-between;font-size:10px;color:#333333;box-sizing:border-box;font-variant-numeric:tabular-nums;">
        <span id="ed-status-left">${VS6_THEME_CONSTANTS.IDE_TITLE_BASE}</span>
        <span class="ed-status" id="ed-char-count" style="font-size:9.5px;color:#444444;white-space:nowrap;font-variant-numeric:tabular-nums;">HR-Lang &#8226; UTF-8</span>
        <span id="ed-pos-info" style="min-width:86px;text-align:right;font-variant-numeric:tabular-nums;">Ln 1, Col 1</span>
      </div>
    </div>
  `;
}

export interface VsImmediateEntry {
  input: string;
  output: string;
  isError?: boolean;
}

export function renderVs6ImmediateHtml(
  history: VsImmediateEntry[] = [
    { input: '? state_count', output: '0 (d-_-b)' },
    { input: '? 20 +_+ 22', output: '42 (d-_-b)' },
  ]
): string {
  const historyLines = history
    .map(
      item => `
    <div style="margin-bottom:1px;line-height:1.35;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
      <span style="color:${VS6_THEME_CONSTANTS.INK_ACCENT_BLUE};font-weight:bold;">&gt; ${escapeHtmlFast(item.input)}</span>
      <span style="color:${VS6_THEME_CONSTANTS.INK_MUTED};"> =&gt; </span>
      <span style="color:${item.isError ? VS6_THEME_CONSTANTS.INK_ERROR : VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">${escapeHtmlFast(item.output)}</span>
    </div>
  `
    )
    .join('');

  return `
    <div id="ed-immediate-container" style="display:flex;flex-direction:column;height:100%;font-family:DejaVu Sans Mono,monospace;font-size:10px;color:${VS6_THEME_CONSTANTS.INK_PRIMARY};background-color:#ffffff;">
      <div id="ed-immediate-history" style="flex:1;overflow-y:auto;padding-right:4px;">
        <div style="color:${VS6_THEME_CONSTANTS.INK_MUTED};margin-bottom:2px;line-height:1.25;">~//~ HR-Lang WASM REPL (? 10 +_+ 32, ? state_count, or type + - * with Space)</div>
        ${historyLines}
      </div>
      <div style="display:flex;align-items:center;gap:4px;border-top:1px solid #cbd5e1;padding-top:2px;margin-top:2px;background-color:${VS6_THEME_CONSTANTS.BG_CONSOLE_CHROME};padding:2px 3px;">
        <span style="color:${VS6_THEME_CONSTANTS.INK_ACCENT_BLUE};font-weight:bold;">?</span>
        <input id="ed-imm-input" class="ed-imm-input ed-immediate-input" type="text" placeholder="HR-Lang expression (e.g. state_count +_+ 10)..." style="flex:1;background-color:#ffffff;border:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};font-family:DejaVu Sans Mono,monospace;font-size:10px;padding:1px 4px;outline:none;" />
        <button id="ed-immediate-run-btn" style="background-color:${VS6_THEME_CONSTANTS.BG_CONTROL_PRIMARY};border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};border-bottom:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};color:${VS6_THEME_CONSTANTS.INK_ACCENT_BLUE};font-size:9.5px;font-weight:bold;padding:1px 7px;cursor:pointer;">Eval</button>
        <button id="ed-immediate-stop-btn" style="display:none;background-color:#fee2e2;border:1px solid #dc2626;color:${VS6_THEME_CONSTANTS.INK_ERROR};font-size:9.5px;font-weight:bold;padding:1px 6px;cursor:pointer;">Stop</button>
      </div>
    </div>
  `;
}

export function bindEditorScrollbar(
  body: HTMLElement,
  syntaxView: HTMLElement | null,
  getTotalLines: () => number
): { rail: HTMLElement | null; updateThumb: (totalLines: number) => void } {
  const rail = body.querySelector('#ed-vscroll-rail') as HTMLElement | null;
  const upBtn = body.querySelector('#ed-scroll-up') as HTMLElement | null;
  const dnBtn = body.querySelector('#ed-scroll-dn') as HTMLElement | null;
  const track = (body.querySelector('#ed-scroll-track') ||
    (rail?.children && rail.children[1] ? rail.children[1] : null)) as HTMLElement | null;
  const thumb = body.querySelector('#ed-scroll-thumb') as HTMLElement | null;

  const getVisibleLines = (): number => {
    const clientH = syntaxView?.clientHeight || 272;
    return Math.max(8, Math.floor(clientH / 17));
  };
  const getMaxScroll = (totalLines: number): number => {
    return Math.max(0, (totalLines - getVisibleLines()) * 17);
  };
  const updateThumb = (totalLines: number): void => {
    if (!syntaxView || !thumb) return;
    const visibleLines = getVisibleLines();
    const pctH = Math.min(100, Math.max(12, Math.round((visibleLines / Math.max(1, totalLines)) * 100)));
    const maxScroll = Math.max(1, getMaxScroll(totalLines));
    const curTopPct =
      totalLines <= visibleLines
        ? 0
        : Math.min(100 - pctH, Math.round((syntaxView.scrollTop / maxScroll) * (100 - pctH)));
    thumb.style.height = `${pctH}%`;
    thumb.style.top = `${curTopPct}%`;
  };
  if (syntaxView) {
    syntaxView.onscroll = () => updateThumb(getTotalLines());
  }
  if (upBtn && syntaxView) {
    upBtn.onclick = () => {
      syntaxView.scrollTop = Math.max(0, syntaxView.scrollTop - 17 * 6);
      updateThumb(getTotalLines());
    };
  }
  if (dnBtn && syntaxView) {
    dnBtn.onclick = () => {
      const totalL = getTotalLines();
      syntaxView.scrollTop = Math.min(getMaxScroll(totalL), syntaxView.scrollTop + 17 * 6);
      updateThumb(totalL);
    };
  }
  if (thumb && track && syntaxView) {
    thumb.onmousedown = (downEvt: MouseEvent) => {
      downEvt.stopPropagation();
      downEvt.preventDefault();
      const startY = downEvt.clientY;
      const startScrollTop = syntaxView.scrollTop;
      const trackH = Math.max(40, track.clientHeight || 220);
      const thumbH = Math.max(16, thumb.offsetHeight || Math.round(trackH * 0.16));
      const usableTrack = Math.max(1, trackH - thumbH);
      const onMove = (moveEvt: MouseEvent) => {
        const totalL = getTotalLines();
        const maxScroll = getMaxScroll(totalL);
        const deltaRatio = (moveEvt.clientY - startY) / usableTrack;
        syntaxView.scrollTop = Math.max(0, Math.min(maxScroll, Math.round(startScrollTop + deltaRatio * maxScroll)));
        updateThumb(totalL);
      };
      const onUp = () => {
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
    track.onmousedown = (trackEvt: MouseEvent) => {
      if (trackEvt.target === thumb) return;
      trackEvt.stopPropagation();
      const rect = track.getBoundingClientRect();
      const trackH = Math.max(1, rect.height || track.clientHeight || 220);
      const clickRatio = Math.max(0, Math.min(1, (trackEvt.clientY - rect.top) / trackH));
      const totalL = getTotalLines();
      syntaxView.scrollTop = Math.round(clickRatio * getMaxScroll(totalL));
      updateThumb(totalL);
    };
  }
  return { rail, updateThumb };
}

export function updateEditorWindowTitle(
  body: HTMLElement,
  wm: WindowManagerInterface | undefined,
  nextWinTitle: string
): void {
  const winEl =
    typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null;
  const titleSpan = winEl
    ? winEl.querySelector('.window-title > span:last-child') || winEl.querySelector('.window-title span')
    : null;
  if (titleSpan) titleSpan.textContent = nextWinTitle;
  const edWin = wm?.getWindow(AppId.Editor);
  if (edWin) {
    edWin.title = nextWinTitle;
    const tbSpan = edWin.taskbarButton?.querySelector('span:last-child');
    if (tbSpan) {
      tbSpan.textContent =
        nextWinTitle.length > 18 ? `${nextWinTitle.slice(0, 17).trimEnd()}\u2026` : nextWinTitle;
    }
  }
}

export function syncEditorWindowIdentity(
  body: HTMLElement,
  wm: WindowManagerInterface | undefined,
  outline: HrOutlineInfo,
  activeFileEl: HTMLElement | null,
  templateSelect: HTMLSelectElement | null,
  dirPrefix: string = '/mnt/exfat'
): string {
  const derivedFile = `${outline.appId}.hr`;
  const cleanDir = dirPrefix.replace(/\/+$/, '') || '/mnt/exfat';
  const nextPath = `${cleanDir}/${derivedFile}`;
  if (activeFileEl) activeFileEl.textContent = nextPath;
  updateEditorWindowTitle(body, wm, `${derivedFile} - ${VS6_THEME_CONSTANTS.IDE_TITLE_BASE}`);
  if (templateSelect) {
    const knownKey = outline.appId.replace(/^hr_/, '');
    const existingOpt = Array.from(templateSelect.options || []).find(o => o.value === knownKey);
    if (existingOpt) {
      templateSelect.value = knownKey;
    } else {
      let customOpt = templateSelect.querySelector('option[data-custom="1"]') as HTMLOptionElement | null;
      if (!customOpt && typeof document !== 'undefined') {
        customOpt = document.createElement('option');
        customOpt.setAttribute('data-custom', '1');
        customOpt.value = '__custom__';
        templateSelect.appendChild(customOpt);
      }
      if (customOpt) {
        customOpt.textContent = outline.appName || derivedFile;
        templateSelect.value = '__custom__';
      }
    }
  }
  return nextPath;
}

export function triggerBrowserDownload(filename: string, dataUri: string): void {
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') return;
  try {
    const a = document.createElement('a');
    a.href = dataUri;
    a.download = filename;
    a.style.display = 'none';
    if (document.body && typeof document.body.appendChild === 'function') {
      document.body.appendChild(a);
      if (typeof a.click === 'function') a.click();
      if (typeof a.remove === 'function') a.remove();
    }
  } catch (err) {
    console.debug('[HR-Code 6.0] Download trigger notice:', err);
  }
}

export function renderExportLinksHtml(
  pkg: HrAppPackage,
  srcText: string
): { cleanId: string; hrappUri: string; html: string } {
  const cleanId = pkg.manifest.id.replace(/^app-/, '');
  const hrappUri = `data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(pkg, null, 2))}`;
  const hrSrcUri = `data:text/plain;charset=utf-8,${encodeURIComponent(srcText)}`;
  const wasmUri = pkg.wasmBase64 ? `data:application/wasm;base64,${pkg.wasmBase64}` : '';
  return {
    cleanId,
    hrappUri,
    html:
      `<div style="margin-top:3px;display:flex;gap:6px;align-items:center;"><a id="ed-dl-hrapp-link" href="${hrappUri}" download="${escapeHtmlFast(cleanId)}.hrapp" style="background-color:#16a34a;color:#ffffff;padding:1px 6px;text-decoration:none;font-weight:bold;">Download ${escapeHtmlFast(cleanId)}.hrapp</a>` +
      (wasmUri
        ? `<a id="ed-dl-wasm-link" href="${wasmUri}" download="${escapeHtmlFast(cleanId)}.wasm" style="background-color:#0369a1;color:#ffffff;padding:1px 6px;text-decoration:none;font-weight:bold;">Download ${escapeHtmlFast(cleanId)}.wasm</a>`
        : '') +
      `<a id="ed-dl-hr-link" href="${hrSrcUri}" download="${escapeHtmlFast(cleanId)}.hr" style="background-color:#0284c7;color:#ffffff;padding:1px 6px;text-decoration:none;font-weight:bold;">Download ${escapeHtmlFast(cleanId)}.hr</a></div>`,
  };
}

export function bindEditorFindAndOperatorControls(
  body: HTMLElement,
  textarea: HTMLTextAreaElement,
  cursor: EditorCursor2DController,
  onMutate: () => void,
  setFindQuery: (query: string) => void
): { toggleFindBar: () => void; handleUnfocusedFindKey: (e: KeyboardEvent) => boolean } {
  const eqBtn = body.querySelector('#ed-insert-eq-btn') as HTMLElement | null;
  const neqBtn = body.querySelector('#ed-insert-neq-btn') as HTMLElement | null;
  const findBtn = body.querySelector('#ed-find-btn') as HTMLElement | null;
  const findBar = body.querySelector('#ed-find-bar') as HTMLElement | null;
  const findInput = body.querySelector('#ed-find-input') as HTMLInputElement | null;
  const findPrev = body.querySelector('#ed-find-prev') as HTMLElement | null;
  const findNext = body.querySelector('#ed-find-next') as HTMLElement | null;
  const findClose = body.querySelector('#ed-find-close') as HTMLElement | null;
  const findCount = body.querySelector('#ed-find-count') as HTMLElement | null;

  let matchPositions: Array<{ line: number; col: number }> = [];
  let matchCursor = 0;

  const refreshMatches = (jumpToFirst: boolean) => {
    const q = (findInput?.value || '').trim();
    setFindQuery(q);
    matchPositions = [];
    if (q.length > 0) {
      const qLower = q.toLowerCase();
      const lines = (textarea.value || '').split('\n');
      for (let i = 0; i < lines.length; i++) {
        let fromIdx = 0;
        const lowerLine = lines[i].toLowerCase();
        while (fromIdx <= lowerLine.length - qLower.length) {
          const hit = lowerLine.indexOf(qLower, fromIdx);
          if (hit === -1) break;
          matchPositions.push({ line: i + 1, col: hit + 1 });
          fromIdx = hit + Math.max(1, qLower.length);
        }
      }
    }
    if (findCount) {
      findCount.textContent =
        matchPositions.length === 0
          ? '0 matches'
          : `${Math.min(matchCursor + 1, matchPositions.length)}/${matchPositions.length}`;
    }
    if (jumpToFirst && matchPositions.length > 0) {
      matchCursor = 0;
      cursor.line = matchPositions[0].line;
      cursor.col = matchPositions[0].col;
    }
    onMutate();
  };

  const stepMatch = (delta: number) => {
    if (matchPositions.length === 0) return;
    matchCursor = (matchCursor + delta + matchPositions.length) % matchPositions.length;
    cursor.line = matchPositions[matchCursor].line;
    cursor.col = matchPositions[matchCursor].col;
    if (findCount) findCount.textContent = `${matchCursor + 1}/${matchPositions.length}`;
    onMutate();
  };

  const toggleFindBar = () => {
    if (!findBar) return;
    const isHidden = findBar.style.display === 'none' || !findBar.style.display;
    findBar.style.display = isHidden ? 'flex' : 'none';
    if (isHidden && findInput) {
      if (
        typeof isStandardRgbBrowser === 'function' &&
        isStandardRgbBrowser() &&
        typeof findInput.focus === 'function'
      ) {
        findInput.focus();
      }
      refreshMatches(false);
    } else {
      setFindQuery('');
      onMutate();
    }
  };

  if (eqBtn) {
    eqBtn.onclick = () => {
      textarea.value = cursor.insertText(textarea.value, ` ${HR_EQ_OPERATOR} `);
      onMutate();
    };
  }
  if (neqBtn) {
    neqBtn.onclick = () => {
      textarea.value = cursor.insertText(textarea.value, ` ${HR_NEQ_OPERATOR} `);
      onMutate();
    };
  }
  if (findBtn) findBtn.onclick = toggleFindBar;
  if (findClose) findClose.onclick = toggleFindBar;
  if (findPrev) findPrev.onclick = () => stepMatch(-1);
  if (findNext) findNext.onclick = () => stepMatch(1);
  if (findInput) {
    findInput.oninput = () => refreshMatches(true);
    findInput.onkeydown = (e: KeyboardEvent) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        stepMatch(e.shiftKey ? -1 : 1);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        toggleFindBar();
      }
    };
  }
  const handleUnfocusedFindKey = (e: KeyboardEvent): boolean => {
    if (!findBar || !findInput || findBar.style.display !== 'flex') return false;
    if (e.target === findInput) return false;
    if (e.key === 'Escape') {
      e.preventDefault();
      toggleFindBar();
      return true;
    }
    if (e.altKey || e.ctrlKey || e.metaKey) return false;
    if (e.key === 'Enter') {
      e.preventDefault();
      stepMatch(e.shiftKey ? -1 : 1);
      return true;
    }
    if (e.key === 'Backspace') {
      e.preventDefault();
      findInput.value = (findInput.value || '').slice(0, -1);
      refreshMatches(true);
      return true;
    }
    if (e.key && e.key.length === 1) {
      e.preventDefault();
      findInput.value = (findInput.value || '') + e.key;
      refreshMatches(true);
      return true;
    }
    return false;
  };
  return { toggleFindBar, handleUnfocusedFindKey };
}

export interface EditorHotkeyCallbacks {
  saveFile: () => void;
  openFileDialog?: () => void;
  closeActiveFile?: () => void;
  createNewProject?: () => void;
  runCompilation: (deploy: boolean, debugMode: boolean) => void;
  toggleBreakpoint: () => void;
  stepOver: () => void;
  stepInto: () => void;
  toggleFindBar: () => void;
  handleUnfocusedFindKey?: (e: KeyboardEvent) => boolean;
  syncSyntaxView: () => void;
  clearDiagnosticAtLine: (line: number) => void;
  isFormDesignerActive?: () => boolean;
  deleteSelectedFormControl?: () => void;
  toggleAutocomplete?: () => void;
  openAutocomplete?: () => void;
  handleAutocompleteKey?: (e: KeyboardEvent) => boolean;
  refreshAutocomplete?: () => void;
  onStatusHint?: (msg: string) => void;
}

export function bindUnfocusedEditorKeydown(
  body: HTMLElement,
  textarea: HTMLTextAreaElement,
  cursor: EditorCursor2DController,
  cb: EditorHotkeyCallbacks
): () => void {
  if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
    return () => {};
  }
  let syntaxAllSelected = false;
  const onKeyDown = (e: KeyboardEvent): void => {
    if (e.defaultPrevented || e.altKey) return;
    const winEl = body.closest('.window-frame');
    if (!winEl || !winEl.classList.contains('active')) return;
    const targetEl = e.target as HTMLElement | null;
    const targetTag = targetEl?.tagName || '';
    const isRawTextarea = targetEl === textarea;

    // Global IDE shortcuts work in both Syntax View and Raw <textarea> mode!
    if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      cb.saveFile();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'o' || e.key === 'O') && cb.openFileDialog) {
      e.preventDefault();
      cb.openFileDialog();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'n' || e.key === 'N') && cb.createNewProject) {
      e.preventDefault();
      cb.createNewProject();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'w' || e.key === 'W') && cb.closeActiveFile) {
      e.preventDefault();
      e.stopImmediatePropagation();
      cb.closeActiveFile();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'b' || e.key === 'B')) {
      e.preventDefault();
      cb.runCompilation(false, false);
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'd' || e.key === 'D')) {
      e.preventDefault();
      cb.runCompilation(true, false);
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === ' ' || e.code === 'Space')) {
      e.preventDefault();
      cb.toggleAutocomplete?.();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'f' || e.key === 'F')) {
      e.preventDefault();
      cb.toggleFindBar();
      return;
    }
    if (e.key === 'F5') {
      e.preventDefault();
      cb.runCompilation(false, true);
      return;
    }
    if (e.key === 'F9') {
      e.preventDefault();
      if (isRawTextarea) cursor.syncFromTextareaSelection(textarea);
      cb.toggleBreakpoint();
      return;
    }
    if (e.key === 'F10') {
      e.preventDefault();
      cb.stepOver();
      return;
    }
    if (e.key === 'F11') {
      e.preventDefault();
      cb.stepInto();
      return;
    }

    if (targetTag === 'INPUT' || targetTag === 'TEXTAREA' || targetTag === 'SELECT') return;
    if (cb.handleUnfocusedFindKey?.(e)) return;

    if (e.key === 'Delete' && cb.isFormDesignerActive?.()) {
      e.preventDefault();
      cb.deleteSelectedFormControl?.();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'z' || e.key === 'Z')) {
      e.preventDefault();
      const prev = e.shiftKey ? cursor.redo(textarea.value) : cursor.undo(textarea.value);
      if (prev !== null) {
        textarea.value = prev;
        cb.syncSyntaxView();
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'y' || e.key === 'Y')) {
      e.preventDefault();
      const next = cursor.redo(textarea.value);
      if (next !== null) {
        textarea.value = next;
        cb.syncSyntaxView();
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')) {
      e.preventDefault();
      const fullVal = textarea.value || '';
      const allLines = fullVal.split('\n');
      cursor.selAnchorLine = 1;
      cursor.selAnchorCol = 1;
      cursor.line = allLines.length;
      cursor.col = (allLines[allLines.length - 1] || '').length + 1;
      if (typeof textarea.setSelectionRange === 'function') {
        textarea.setSelectionRange(0, fullVal.length);
      }
      ClipboardManager.setText(fullVal);
      syntaxAllSelected = true;
      cb.syncSyntaxView();
      cb.onStatusHint?.(`Selected all (${fullVal.length} chars)`);
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'c' || e.key === 'C')) {
      e.preventDefault();
      const fullVal = textarea.value || '';
      const selText = cursor.getSelectedText(fullVal);
      if (selText.length > 0) {
        ClipboardManager.setText(selText);
        cb.onStatusHint?.(`Copied selection (${selText.length} chars)`);
        return;
      }
      const lines = fullVal.split('\n');
      cursor.clampToSource(fullVal);
      const hasFullRange =
        syntaxAllSelected ||
        ((textarea.selectionStart ?? 0) === 0 &&
          (textarea.selectionEnd ?? 0) === fullVal.length &&
          fullVal.length > 0);
      const copied = hasFullRange ? fullVal : (lines[cursor.line - 1] || '');
      ClipboardManager.setText(copied);
      cb.onStatusHint?.(hasFullRange ? `Copied file (${copied.length} chars)` : `Copied line ${cursor.line}`);
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'x' || e.key === 'X')) {
      e.preventDefault();
      syntaxAllSelected = false;
      const src = textarea.value || '';
      const selText = cursor.getSelectedText(src);
      if (selText.length > 0) {
        ClipboardManager.setText(selText);
        textarea.value = cursor.deleteSelection(src);
        cb.clearDiagnosticAtLine(cursor.line);
        cb.syncSyntaxView();
        cb.onStatusHint?.(`Cut selection (${selText.length} chars)`);
        return;
      }
      const lines = src.split('\n');
      cursor.clampToSource(src);
      const removedLine = lines[cursor.line - 1] || '';
      ClipboardManager.setText(removedLine);
      cursor.pushUndo(src);
      lines.splice(cursor.line - 1, 1);
      if (lines.length === 0) lines.push('');
      textarea.value = lines.join('\n');
      cursor.col = 1;
      cursor.clampToSource(textarea.value);
      cb.clearDiagnosticAtLine(cursor.line);
      cb.syncSyntaxView();
      cb.onStatusHint?.(`Cut line ${cursor.line}`);
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'v' || e.key === 'V')) {
      e.preventDefault();
      syntaxAllSelected = false;
      const applyPaste = (clip: string): void => {
        if (!clip) return;
        const base = cursor.getNormalizedSelection()
          ? cursor.deleteSelection(textarea.value || '')
          : (textarea.value || '');
        textarea.value = cursor.insertText(base, clip);
        cb.clearDiagnosticAtLine(cursor.line);
        cb.syncSyntaxView();
        cb.onStatusHint?.(`Pasted ${clip.length} chars`);
      };
      const localClip = ClipboardManager.getText();
      if (localClip) {
        applyPaste(localClip);
      } else {
        void ClipboardManager.syncFromHostAsync().then(applyPaste).catch(err => {
          console.debug('[HR-Code] Clipboard paste sync skipped:', err);
        });
      }
      return;
    }
    if (e.ctrlKey || e.metaKey) return;
    if (cb.handleAutocompleteKey?.(e)) return;

    const isNavKey =
      e.key === 'ArrowLeft' ||
      e.key === 'ArrowRight' ||
      e.key === 'ArrowUp' ||
      e.key === 'ArrowDown' ||
      e.key === 'Home' ||
      e.key === 'End' ||
      e.key === 'PageUp' ||
      e.key === 'PageDown';
    if (isNavKey) {
      if (e.shiftKey) {
        if (cursor.selAnchorLine === null || cursor.selAnchorCol === null) {
          cursor.selAnchorLine = cursor.line;
          cursor.selAnchorCol = cursor.col;
        }
      } else {
        cursor.clearSelection();
      }
    } else if (
      cursor.getNormalizedSelection() &&
      (e.key === 'Backspace' || e.key === 'Delete' || e.key.length === 1 || e.key === 'Enter')
    ) {
      textarea.value = cursor.deleteSelection(textarea.value || '');
      if (e.key === 'Backspace' || e.key === 'Delete') {
        syntaxAllSelected = false;
        e.preventDefault();
        cb.clearDiagnosticAtLine(cursor.line);
        cb.syncSyntaxView();
        cb.refreshAutocomplete?.();
        return;
      }
    }

    const editRes = cursor.handleEditKey(e.key, textarea.value || '');
    if (editRes.handled) {
      syntaxAllSelected = false;
      e.preventDefault();
      if (editRes.mutated) {
        textarea.value = editRes.updatedText;
        cb.clearDiagnosticAtLine(cursor.line);
      }
      cb.syncSyntaxView();
      if (e.key === '.' && editRes.mutated) {
        const curLine = (textarea.value.split('\n')[cursor.line - 1] || '').slice(0, cursor.col - 1);
        if (/\b(?:hrOs|api|bus|apps|vfs|clipboard|shared|ui|audio|ipc|system)\.$/.test(curLine)) {
          cb.openAutocomplete?.();
          return;
        }
      }
      cb.refreshAutocomplete?.();
    }
  };
  window.addEventListener('keydown', onKeyDown);
  return () => window.removeEventListener('keydown', onKeyDown);
}
