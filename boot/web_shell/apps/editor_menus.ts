/**
 * HR-Code 6.0 IDE — Menu Bar Dropdown, Immediate REPL & ExFAT Package Helpers
 * ===========================================================================
 * Modularized menu-bar actions, Immediate REPL evaluation/history controller,
 * and ExFAT/VFS .hrapp container persistence for HR-Code 6.0.
 */

import { WindowManagerInterface } from '../core/types';
import { applySolidSurface, isStandardRgbBrowser } from '../core/surface';
import { ClipboardManager } from '../core/clipboard';
import { HrAppPackage, HrCompiler } from '../core/hr_sdk';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';
import { USB_SERVICE } from '../core/usb_service';
import { HR_WASM_BACKEND } from '../core/hr_wasm_backend';
import { canUseWasmBlobWorker, cancelActiveGuestWasmRun } from '../core/hr_host_wasi';
import { HR_DEBUG_ENGINE, renderVs6CallStackHtml, VsDebugState, VsViewMode } from '../core/hr_debugger';
import {
  EditorCursor2DController,
  HR_EQ_OPERATOR,
  HR_NEQ_OPERATOR,
  VsImmediateEntry,
  renderVs6ImmediateHtml,
} from './editor_chrome';
import { renderExportLinksHtml, triggerBrowserDownload } from './editor_new_project';
import { evaluateMathExpression } from './calculator';
import { expandTrailingAsciiOperatorOnSpace } from './editor_hr_smart_edit';
import { escapeHtmlFast, generateHrAstSummaryHtml } from '../core/hr_syntax';
import { VsFormModel } from '../core/hr_debugger';
import { serializeFormModelToFrm } from '../core/hr_form_file';
import {
  isKernelExfatMounted,
  readKernelExfatTextAsync,
  writeKernelExfatFileAsync,
} from '../core/hr_app_lifecycle';
import { openEditorDiskDialog } from './editor_disk_dialog';
export { openEditorDiskDialog };
import {
  discoverVfsWasmFiles,
  executeWasiModuleHeadless,
  formatWasmByteSize,
  resolveWasmModuleForExecution,
} from './wasm_runner';

export function formatCompilerBuildLogsHtml(logs: string[]): string {
  return logs
    .map(rawLine => {
      const isErrRaw =
        rawLine.includes('✗') ||
        rawLine.includes('🚫') ||
        rawLine.includes('😵') ||
        rawLine.includes('→ Line') ||
        /\berror at line\b/i.test(rawLine);
      const normalized = rawLine
        .replace(/\u2699\uFE0F?\s*/gu, '▸ ')
        .replace(/[\u{1F000}-\u{1FFFF}\u2705]/gu, isErrRaw ? '' : '✓')
        .trimEnd();
      const isErrLine = isErrRaw || normalized.includes('✗');
      const lineMatch = /→\s*Line\s+(\d+)(?:,\s*Col\s+(\d+))?/i.exec(normalized);
      let color = '#334155';
      if (isErrLine) color = '#b91c1c';
      else if (normalized.includes('✓')) color = '#15803d';
      else if (normalized.includes('▸')) color = '#0369a1';
      else if (normalized.includes('⚡')) color = '#92400e';
      const cls = isErrLine ? ' class="ed-log-error-line"' : '';
      const diagAttrs = lineMatch
        ? ` data-diag-line="${lineMatch[1]}" data-diag-col="${lineMatch[2] || '1'}" title="Click to jump to Line ${lineMatch[1]}"`
        : '';
      const jumpCss = lineMatch ? 'cursor:pointer;text-decoration:underline;' : '';
      return `<div${cls}${diagAttrs} style="color:${color};min-height:15px;line-height:15px;margin:0;white-space:pre-wrap;${jumpCss}">${escapeHtmlFast(normalized)}</div>`;
    })
    .join('');
}

export function persistFormModelToPath(formModel: VsFormModel, formPath: string | null): string | null {
  if (!formPath) return null;
  const frmText = serializeFormModelToFrm(formModel, 'Form1');
  const hrFs = typeof window !== 'undefined' ? window.hrOs?.fs : undefined;
  if (hrFs && typeof hrFs.writeFile === 'function') {
    hrFs.writeFile(formPath, frmText);
  }
  EXFAT_SERVICE.writeFile(formPath, frmText);
  VFS_INSTANCE.writeFile(formPath, frmText);
  if (formPath === '/mnt/exfat/Form1.frm') {
    VFS_INSTANCE.writeFile('/tmp/Form1.frm', frmText);
  }
  void writeKernelExfatFileAsync(formPath, frmText);
  USER_SAVED_EXFAT_PATHS.add(formPath);
  return frmText;
}

export function exportEditorPackageToUsbAndHub(opts: {
  textarea: HTMLTextAreaElement;
  formModel: VsFormModel;
  persistForm?: () => void;
  logLines: HTMLElement | null;
  tabPkg: HTMLElement | null;
  statusLeft: HTMLElement | null;
  wm?: WindowManagerInterface;
  ideBrand: string;
  setConsoleTabActive: (el: HTMLElement | null) => void;
  setLastCompiledPkg: (pkg: HrAppPackage) => void;
  onCompileFailed: () => void;
}): void {
  const performExport = (): void => {
    opts.persistForm?.();
    const res = HrCompiler.compile(opts.textarea.value);
    if (!res.success || !res.package) {
      opts.onCompileFailed();
      return;
    }
    opts.setLastCompiledPkg(res.package);
    const exp = USB_SERVICE.exportShareableApp(res.package, true);
    const dl = renderExportLinksHtml(res.package, opts.textarea.value);
    triggerBrowserDownload(`${dl.cleanId}.hrapp`, dl.hrappUri);
    if (opts.logLines) {
      opts.setConsoleTabActive(opts.tabPkg);
      opts.logLines.innerHTML = `<div style="color:#15803d;font-weight:bold;">&#10003; [EXPORTED ${escapeHtmlFast(dl.cleanId)}.hrapp TO BROWSER DOWNLOAD, USB (E:) &amp; EXFAT (C:)]</div><div style="color:#0369a1;">USB Stick: <b>${escapeHtmlFast(exp.usbPath)}</b> (BOT CBW #${exp.cbwTag}) &#8226; ExFAT: <b>${escapeHtmlFast(exp.exfatPath)}</b> (${exp.size} B)</div>${dl.html}`;
    }
    if (opts.statusLeft) opts.statusLeft.textContent = `Exported ${dl.cleanId}.hrapp (${exp.signature})`;
    opts.wm?.notify(`Exported ${dl.cleanId}.hrapp to USB (E:) & ExFAT (C:)!`, 'success', opts.ideBrand);
  };
  if (HR_WASM_BACKEND.isRustCompilerLoaded()) {
    performExport();
  } else {
    void HR_WASM_BACKEND.ensureRustCompilerLoaded().then(performExport);
  }
}

export function saveEditorBufferToDisk(opts: {
  targetSavePath: string;
  sourceCode: string;
  logLines: HTMLElement;
  tabLogs: HTMLElement | null;
  setConsoleTabActive: (el: HTMLElement | null) => void;
  wm?: WindowManagerInterface;
  ideBrand: string;
}): void {
  const hrFs = window.hrOs?.fs;
  let resMsg = '';
  if (hrFs && typeof hrFs.writeFile === 'function') {
    hrFs.writeFile(opts.targetSavePath, opts.sourceCode);
    EXFAT_SERVICE.writeFile(opts.targetSavePath, opts.sourceCode);
    VFS_INSTANCE.writeFile(opts.targetSavePath, opts.sourceCode);
    resMsg = `Synced to host VFS & ExFAT storage (${opts.sourceCode.length} bytes)`;
  } else {
    const res = EXFAT_SERVICE.writeFile(opts.targetSavePath, opts.sourceCode);
    VFS_INSTANCE.writeFile(opts.targetSavePath, opts.sourceCode);
    resMsg = res.message;
  }
  void writeKernelExfatFileAsync(opts.targetSavePath, opts.sourceCode);
  USER_SAVED_EXFAT_PATHS.add(opts.targetSavePath);
  const stats = EXFAT_SERVICE.getStats();
  opts.setConsoleTabActive(opts.tabLogs);
  opts.logLines.innerHTML = `
    <div style="color:#15803d;font-weight:bold;">[EXFAT / VFS SERVICE] Saved to ${escapeHtmlFast(opts.targetSavePath)}</div>
    <div style="color:#0369a1;">&#10003; ${escapeHtmlFast(resMsg)}</div>
    <div style="color:#475569;">BufferCache Telemetry: ${stats.slotsValid}/${stats.slotsTotal} slots active &#8226; ${stats.dirtyCount} dirty &#8226; Hit ratio: ${stats.hitRatio}% (${stats.readHits} hits / ${stats.readMisses} misses)</div>
  `;
  opts.logLines.scrollTop = opts.logLines.scrollHeight;
  opts.wm?.notify(`Saved ${opts.targetSavePath}`, 'success', opts.ideBrand);
}

export function bindEditorDebugToolbar(opts: {
  textarea: HTMLTextAreaElement;
  cursor: EditorCursor2DController;
  bkptBtn: HTMLElement | null;
  pauseBtn: HTMLElement | null;
  stepOverBtn: HTMLElement | null;
  stepIntoBtn: HTMLElement | null;
  stopBtn: HTMLElement | null;
  statusLeft: HTMLElement | null;
  wm?: WindowManagerInterface;
  ideBrand: string;
  switchViewMode: (mode: VsViewMode) => void;
  syncSyntaxView: () => void;
  renderDebuggerLocalsInConsole: () => void;
}): void {
  const { textarea, cursor, bkptBtn, pauseBtn, stepOverBtn, stepIntoBtn, stopBtn, statusLeft, wm } = opts;
  if (bkptBtn) {
    bkptBtn.onclick = () => {
      if (cursor.line === 1) {
        const lines = (textarea.value || '').split('\n');
        const fnIdx = lines.findIndex(l => l.includes('cook '));
        if (fnIdx !== -1) cursor.line = fnIdx + 2;
      }
      const added = HR_DEBUG_ENGINE.toggleBreakpoint(cursor.line);
      opts.switchViewMode(VsViewMode.CodeBehind);
      opts.renderDebuggerLocalsInConsole();
      const fileLbl = (cursor.filePath || 'Form1.hr').split('/').pop() || 'Form1.hr';
      wm?.notify(
        added ? `Breakpoint set at ${fileLbl}:${cursor.line}` : `Cleared breakpoint at ${fileLbl}:${cursor.line}`,
        'info',
        opts.ideBrand
      );
    };
  }
  if (pauseBtn) {
    pauseBtn.onclick = () => {
      const lines = (textarea.value || '').split('\n');
      const fnIdx = lines.findIndex(l => l.includes('cook '));
      const fnMatch = fnIdx !== -1 ? /\bcook\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(lines[fnIdx]) : null;
      const fnName = fnMatch ? fnMatch[1] : 'main';
      const appMatch = /\bapp\s+([A-Za-z0-9_-]+)/.exec(textarea.value || '');
      const appId = appMatch ? `app-${appMatch[1]}` : 'app-hr-script';
      const targetLine = fnIdx !== -1 ? fnIdx + 2 : Math.max(1, lines.length - 4);
      HR_DEBUG_ENGINE.setBreakpoint(targetLine, true);
      HR_DEBUG_ENGINE.interceptOrExecuteEvent(appId, fnName, 'pause', 0, 1, textarea.value, () => {});
      cursor.line = targetLine;
      cursor.col = 1;
      opts.switchViewMode(VsViewMode.CodeBehind);
      opts.renderDebuggerLocalsInConsole();
      if (statusLeft) statusLeft.textContent = `Paused @ Line ${targetLine} [break]`;
    };
  }
  if (stepOverBtn) {
    stepOverBtn.onclick = () => {
      if (HR_DEBUG_ENGINE.getState() !== VsDebugState.PausedAtBreakpoint) {
        pauseBtn?.click();
        return;
      }
      const stepRes = HR_DEBUG_ENGINE.stepNext();
      if (stepRes.line !== null) {
        cursor.line = stepRes.line;
        cursor.col = 1;
      }
      opts.switchViewMode(VsViewMode.CodeBehind);
      opts.renderDebuggerLocalsInConsole();
      if (statusLeft && stepRes.line !== null) statusLeft.textContent = `Paused @ Line ${stepRes.line} [break]`;
    };
  }
  if (stepIntoBtn) {
    stepIntoBtn.onclick = () => {
      if (HR_DEBUG_ENGINE.getState() !== VsDebugState.PausedAtBreakpoint) {
        pauseBtn?.click();
        return;
      }
      const stepRes = HR_DEBUG_ENGINE.stepInto(textarea.value);
      if (stepRes.line !== null) {
        cursor.line = stepRes.line;
        cursor.col = 1;
      }
      opts.switchViewMode(VsViewMode.CodeBehind);
      opts.renderDebuggerLocalsInConsole();
      if (statusLeft && stepRes.line !== null) statusLeft.textContent = `Paused @ Line ${stepRes.line} [break]`;
    };
  }
  if (stopBtn) {
    stopBtn.onclick = () => {
      cancelActiveGuestWasmRun();
      HR_DEBUG_ENGINE.stopDebugging();
      opts.syncSyntaxView();
      opts.renderDebuggerLocalsInConsole();
      if (statusLeft) statusLeft.textContent = 'Debugging stopped • Design Mode [design]';
      wm?.notify('Stopped HR-Lang debugging session', 'info', opts.ideBrand);
    };
  }
}

export interface PersistedExfatResult {
  hrPath: string;
  exfatAppPath: string;
  appsPath: string;
  byteLen: number;
}

export function persistEditorPackageToExfat(pkg: HrAppPackage, srcCode: string): PersistedExfatResult {
  const cleanId = pkg.manifest.id.replace(/^app-/, '');
  const hrPath = `/mnt/exfat/${cleanId}.hr`;
  const exfatAppPath = `/mnt/exfat/${cleanId}.hrapp`;
  const appsPath = `/apps/${cleanId}.hrapp`;
  const serialized = JSON.stringify(pkg);
  const hrFs = window.hrOs?.fs;
  if (hrFs && typeof hrFs.writeFile === 'function') {
    hrFs.writeFile(hrPath, srcCode);
    hrFs.writeFile(exfatAppPath, serialized);
    hrFs.writeFile(appsPath, serialized);
  } else {
    EXFAT_SERVICE.writeFile(hrPath, srcCode);
    EXFAT_SERVICE.writeFile(exfatAppPath, serialized);
    EXFAT_SERVICE.writeFile(appsPath, serialized);
    VFS_INSTANCE.writeFile(hrPath, srcCode);
    VFS_INSTANCE.writeFile(exfatAppPath, serialized);
    VFS_INSTANCE.writeFile(appsPath, serialized);
  }
  USB_SERVICE.exportShareableApp(pkg, false);
  return { hrPath, exfatAppPath, appsPath, byteLen: serialized.length };
}

export interface EditorConsoleTabsContext {
  textarea: HTMLTextAreaElement;
  persistForm?: () => void;
  logLines: HTMLElement | null;
  tabLocals: HTMLElement | null;
  tabStack: HTMLElement | null;
  tabLogs: HTMLElement | null;
  tabAst: HTMLElement | null;
  tabPkg: HTMLElement | null;
  tabImmediate: HTMLElement | null;
  tabWasi?: HTMLElement | null;
  setConsoleTabActive: (activeEl: HTMLElement | null) => void;
  renderDebuggerLocalsInConsole: () => void;
  runCompilation: (andDeploy: boolean, andRun?: boolean) => void;
  getLastCompiledPkg: () => HrAppPackage | undefined;
  setLastCompiledPkg: (pkg: HrAppPackage) => void;
  onJumpToLine?: (line: number, col: number) => void;
}

const BOUND_REPL_LOG_LISTENERS = new WeakMap<HTMLElement, (e: KeyboardEvent) => void>();
const BOUND_DIAG_CLICK_LISTENERS = new WeakMap<HTMLElement, (e: MouseEvent) => void>();

export function bindEditorConsoleAndRepl(ctx: EditorConsoleTabsContext): {
  renderImmediateTab: (focusInput?: boolean) => void;
  renderWasiTab: (initialTarget?: string, autoRun?: boolean) => void;
  unbindConsoleAndRepl: () => void;
} {
  const immediateHistory: VsImmediateEntry[] = [
    { input: '? state_count', output: '0 (d-_-b)' },
    { input: '? 20 +_+ 22', output: '42 (d-_-b)' },
  ];
  const replExprHistory: string[] = ['state_count', '20 +_+ 22'];
  let replHistCursor = replExprHistory.length;
  let cancelActiveRepl: (() => void) | null = null;

  const commitReplResult = (
    expr: string,
    hrReplRes: { value: string; isError: boolean }
  ): void => {
    let output = '';
    let isError = false;
    if (!hrReplRes.isError && hrReplRes.value) {
      output = hrReplRes.value;
    } else if (
      hrReplRes.value &&
      (hrReplRes.value.includes('timed out') || hrReplRes.value.includes('stopped by user'))
    ) {
      output = hrReplRes.value;
      isError = true;
    } else {
      const mathVal = evaluateMathExpression(expr);
      if (mathVal !== 'Error') {
        output = mathVal;
      } else {
        output = hrReplRes.value || `Unbound or invalid HR-Lang expression: ${expr}`;
        isError = true;
      }
    }
    immediateHistory.push({ input: `? ${expr}`, output, isError });
    if (!ctx.logLines || ctx.logLines.querySelector('#ed-immediate-container')) {
      renderImmediateTab(true);
    }
  };

  const evaluateImmediateInput = (rawInput: string): void => {
    const raw = rawInput.trim();
    if (!raw) return;
    const expr = raw.replace(/^\?\s*/, '').trim();
    if (!expr) return;
    if (replExprHistory[replExprHistory.length - 1] !== expr) {
      replExprHistory.push(expr);
    }
    replHistCursor = replExprHistory.length;
    const locals = HR_DEBUG_ENGINE.getLocals();

    if (canUseWasmBlobWorker() && HR_WASM_BACKEND.isRustCompilerLoaded()) {
      if (cancelActiveRepl) {
        cancelActiveRepl();
        cancelActiveRepl = null;
      }
      const stopReplBtn = ctx.logLines?.querySelector('#ed-immediate-stop-btn') as HTMLElement | null;
      const runReplBtn = ctx.logLines?.querySelector('#ed-immediate-run-btn') as HTMLButtonElement | null;
      if (stopReplBtn) stopReplBtn.style.display = 'inline-block';
      if (runReplBtn) runReplBtn.disabled = true;
      const job = HR_WASM_BACKEND.evaluateReplExpressionCancellable(expr, ctx.textarea.value, locals);
      cancelActiveRepl = job.cancel;
      void job.promise.then(res => {
        if (cancelActiveRepl === job.cancel) {
          cancelActiveRepl = null;
        }
        commitReplResult(expr, res);
      });
      return;
    }

    const hrReplRes = HR_WASM_BACKEND.evaluateReplExpression(expr, ctx.textarea.value, locals);
    commitReplResult(expr, hrReplRes);
  };

  let replLastAutoRevert: {
    readonly expectedVal: string;
    readonly expectedPos: number;
    readonly revertedVal: string;
    readonly revertedPos: number;
  } | null = null;

  const handleReplKeydown = (e: KeyboardEvent, immInput: HTMLInputElement): void => {
    if (e.key === ' ' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const val = immInput.value || '';
      const selStart = immInput.selectionStart ?? val.length;
      const selEnd = immInput.selectionEnd ?? val.length;
      if (selStart === selEnd) {
        const before = val.slice(0, selStart);
        const after = val.slice(selEnd);
        const exp = expandTrailingAsciiOperatorOnSpace(before, true);
        if (exp) {
          e.preventDefault();
          const nextVal = exp.replaced + after;
          const nextPos = exp.replaced.length;
          immInput.value = nextVal;
          if (typeof immInput.setSelectionRange === 'function') {
            immInput.setSelectionRange(nextPos, nextPos);
          }
          replLastAutoRevert = {
            expectedVal: nextVal,
            expectedPos: nextPos,
            revertedVal: val,
            revertedPos: selStart,
          };
          return;
        }
      }
      replLastAutoRevert = null;
      return;
    }
    if (e.key === 'Backspace' && replLastAutoRevert && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const val = immInput.value || '';
      const selStart = immInput.selectionStart ?? val.length;
      const selEnd = immInput.selectionEnd ?? val.length;
      if (
        selStart === selEnd &&
        val === replLastAutoRevert.expectedVal &&
        selStart === replLastAutoRevert.expectedPos
      ) {
        e.preventDefault();
        const rev = replLastAutoRevert;
        replLastAutoRevert = null;
        immInput.value = rev.revertedVal;
        if (typeof immInput.setSelectionRange === 'function') {
          immInput.setSelectionRange(rev.revertedPos, rev.revertedPos);
        }
        return;
      }
      replLastAutoRevert = null;
      return;
    }
    replLastAutoRevert = null;
    if (e.key === 'Enter') {
      e.preventDefault();
      e.stopPropagation();
      evaluateImmediateInput(immInput.value);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (replExprHistory.length > 0) {
        replHistCursor = Math.max(0, replHistCursor - 1);
        immInput.value = replExprHistory[replHistCursor] || '';
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (replHistCursor < replExprHistory.length - 1) {
        replHistCursor++;
        immInput.value = replExprHistory[replHistCursor] || '';
      } else {
        replHistCursor = replExprHistory.length;
        immInput.value = '';
      }
    }
  };

  const renderImmediateTab = (focusInput: boolean = true): void => {
    if (!ctx.logLines) return;
    ctx.setConsoleTabActive(ctx.tabImmediate);
    ctx.logLines.innerHTML = renderVs6ImmediateHtml(immediateHistory);
    const immHist = ctx.logLines.querySelector('#ed-immediate-history') as HTMLElement | null;
    if (immHist) immHist.scrollTop = immHist.scrollHeight;
    const immInput = ctx.logLines.querySelector('#ed-imm-input') as HTMLInputElement | null;
    const immBtn = ctx.logLines.querySelector('#ed-immediate-run-btn') as HTMLElement | null;
    const immStopBtn = ctx.logLines.querySelector('#ed-immediate-stop-btn') as HTMLElement | null;
    if (immBtn && immInput) {
      immBtn.onclick = () => evaluateImmediateInput(immInput.value);
    }
    if (immStopBtn) {
      immStopBtn.style.display = cancelActiveRepl ? 'inline-block' : 'none';
      immStopBtn.onclick = () => {
        if (cancelActiveRepl) {
          const fn = cancelActiveRepl;
          cancelActiveRepl = null;
          fn();
        }
      };
    }
    if (immInput) {
      immInput.onkeydown = (e: KeyboardEvent) => handleReplKeydown(e, immInput);
      if (
        focusInput &&
        typeof isStandardRgbBrowser === 'function' &&
        isStandardRgbBrowser() &&
        typeof immInput.focus === 'function'
      ) {
        immInput.focus();
      }
    }
  };

  const onLogLinesKeydown = (e: KeyboardEvent): void => {
    const target = e.target as HTMLElement | null;
    if (target && (target.id === 'ed-imm-input' || target.classList?.contains('ed-imm-input'))) {
      if (!target.onkeydown) {
        handleReplKeydown(e, target as HTMLInputElement);
      }
    }
  };

  const onLogLinesClick = (e: MouseEvent): void => {
    const tgt = e.target as HTMLElement | null;
    const row = tgt && typeof tgt.closest === 'function' ? (tgt.closest('[data-diag-line]') as HTMLElement | null) : null;
    if (!row || !ctx.onJumpToLine) return;
    const ln = parseInt(row.getAttribute('data-diag-line') || '1', 10) || 1;
    const col = parseInt(row.getAttribute('data-diag-col') || '1', 10) || 1;
    ctx.onJumpToLine(Math.max(1, ln), Math.max(1, col));
  };

  if (ctx.logLines) {
    const prevListener = BOUND_REPL_LOG_LISTENERS.get(ctx.logLines);
    if (prevListener && typeof ctx.logLines.removeEventListener === 'function') {
      ctx.logLines.removeEventListener('keydown', prevListener);
    }
    const prevClick = BOUND_DIAG_CLICK_LISTENERS.get(ctx.logLines);
    if (prevClick && typeof ctx.logLines.removeEventListener === 'function') {
      ctx.logLines.removeEventListener('click', prevClick);
    }
    if (typeof ctx.logLines.addEventListener === 'function') {
      ctx.logLines.addEventListener('keydown', onLogLinesKeydown);
      ctx.logLines.addEventListener('click', onLogLinesClick);
      BOUND_REPL_LOG_LISTENERS.set(ctx.logLines, onLogLinesKeydown);
      BOUND_DIAG_CLICK_LISTENERS.set(ctx.logLines, onLogLinesClick);
    }
  }

  if (ctx.tabLogs && ctx.tabAst && ctx.tabPkg && ctx.logLines) {
    const logLinesEl = ctx.logLines;
    ctx.tabLogs.onclick = () => {
      ctx.setConsoleTabActive(ctx.tabLogs);
      ctx.runCompilation(false, false);
    };
    if (ctx.tabLocals) ctx.tabLocals.onclick = () => ctx.renderDebuggerLocalsInConsole();
    if (ctx.tabStack) {
      ctx.tabStack.onclick = () => {
        ctx.setConsoleTabActive(ctx.tabStack);
        logLinesEl.innerHTML = renderVs6CallStackHtml(
          HR_DEBUG_ENGINE.getCallStack(ctx.textarea.value),
          HR_DEBUG_ENGINE.getBreakpoints()
        );
      };
    }
    if (ctx.tabImmediate) ctx.tabImmediate.onclick = () => renderImmediateTab(true);
    if (ctx.tabWasi) ctx.tabWasi.onclick = () => renderWasiTab();
    ctx.tabAst.onclick = () => {
      ctx.setConsoleTabActive(ctx.tabAst);
      logLinesEl.innerHTML = generateHrAstSummaryHtml(ctx.textarea.value, ctx.getLastCompiledPkg());
    };
    ctx.tabPkg.onclick = () => {
      ctx.setConsoleTabActive(ctx.tabPkg);
      ctx.persistForm?.();
      const res = HrCompiler.compile(ctx.textarea.value);
      const pkg = res.package;
      if (pkg) {
        ctx.setLastCompiledPkg(pkg);
        const saved = persistEditorPackageToExfat(pkg, ctx.textarea.value);
        logLinesEl.innerHTML = `
          <div style="color:#15803d;font-weight:bold;">[ExFAT .hrapp Container &#8226; ${escapeHtmlFast(saved.exfatAppPath)}]</div>
          <div style="color:#003c74;">ID: <b>${escapeHtmlFast(pkg.manifest.id)}</b> &#8226; Name: <b>"${escapeHtmlFast(pkg.manifest.name)}"</b> &#8226; Category: <b>${escapeHtmlFast(pkg.manifest.category)}</b></div>
          <div style="color:#334155;font-variant-numeric:tabular-nums;">Window: ${pkg.manifest.width}x${pkg.manifest.height} &#8226; IconBg: ${escapeHtmlFast(pkg.manifest.iconBg || '')} &#8226; Size: ${saved.byteLen} B</div>
        `;
      } else {
        logLinesEl.innerHTML =
          `<div style="color:#b91c1c;font-weight:bold;">Cannot inspect .hrapp package: fix compilation errors in the Output tab first.</div>` +
          formatCompilerBuildLogsHtml(res.logs.slice(0, 4));
      }
    };
  }

  let lastWasiTarget = '__editor__';
  let lastWasiArgs = '40 2';
  const renderWasiTab = (initialTarget?: string, autoRun: boolean = false): void => {
    if (!ctx.logLines) return;
    if (initialTarget) lastWasiTarget = initialTarget;
    if (ctx.tabWasi) ctx.setConsoleTabActive(ctx.tabWasi);
    const diskWasm = discoverVfsWasmFiles();
    if (initialTarget && initialTarget.startsWith('/') && !diskWasm.includes(initialTarget)) {
      diskWasm.unshift(initialTarget);
    }
    const baseOpts: Array<[string, string]> = [
      ['__editor__', 'Active Editor (.hr -> .wasm)'],
      ['/mnt/exfat/hello.wasm', 'C:\\hello.wasm (WASI Preview 1)'],
      ['sieve', 'wasi_server.wasm (Prime Sieve)'],
      ['math', 'math_engine.wasm (JIT i32)'],
    ];
    for (const p of diskWasm) {
      if (!baseOpts.some(([k]) => k === p)) {
        baseOpts.push([p, p.startsWith('/mnt/exfat/') ? `C:\\${p.slice(11)}` : p]);
      }
    }
    const optsHtml = baseOpts
      .map(([v, lbl]) => `<option value="${escapeHtmlFast(v)}"${v === lastWasiTarget ? ' selected' : ''}>${escapeHtmlFast(lbl)}</option>`)
      .join('');
    const logHost = ctx.logLines;
    logHost.innerHTML =
      `<div id="ed-wasi-pane" style="display:flex;flex-direction:column;gap:3px;height:100%;font-family:DejaVu Sans Mono,monospace;font-size:10px;">` +
      `<div style="display:flex;align-items:center;gap:4px;background-color:#ece9d8;padding:2px 4px;border:1px solid #d4d0c8;flex-wrap:nowrap;">` +
      `<select id="ed-wasi-select" style="background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-size:9.5px;max-width:210px;">${optsHtml}</select>` +
      `<span style="font-size:9.5px;color:#334155;">Args:</span>` +
      `<input id="ed-wasi-args" type="text" value="${escapeHtmlFast(lastWasiArgs)}" placeholder="argv..." style="width:88px;background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-family:DejaVu Sans Mono,monospace;font-size:9.5px;padding:1px 4px;" />` +
      `<button id="ed-wasi-run" style="background-color:#16a34a;color:#ffffff;border:1px solid #047857;font-size:9.5px;font-weight:bold;padding:1px 8px;cursor:pointer;">Run</button>` +
      `<button id="ed-wasi-hex" style="background-color:#ece9d8;color:#003c74;border:1px solid #7f9db9;font-size:9.5px;font-weight:bold;padding:1px 6px;cursor:pointer;">Hex</button>` +
      `<span id="ed-wasi-badge" style="margin-left:auto;font-size:9px;color:#475569;font-variant-numeric:tabular-nums;">WASI Preview 1</span>` +
      `</div>` +
      `<pre id="ed-wasi-out" style="margin:0;flex:1;overflow:auto;white-space:pre-wrap;color:#0f172a;line-height:1.35;">Select a .wasm module or compile active .hr source and click [Run] (or run 'wasm &lt;file&gt;' in Command Prompt).</pre>` +
      `</div>`;
    const selEl = logHost.querySelector('#ed-wasi-select') as HTMLSelectElement | null;
    const argsEl = logHost.querySelector('#ed-wasi-args') as HTMLInputElement | null;
    const runBtnEl = logHost.querySelector('#ed-wasi-run') as HTMLElement | null;
    const hexBtnEl = logHost.querySelector('#ed-wasi-hex') as HTMLElement | null;
    const outPre = logHost.querySelector('#ed-wasi-out') as HTMLElement | null;
    const badgeSp = logHost.querySelector('#ed-wasi-badge') as HTMLElement | null;
    const execMode = async (hexOnly: boolean): Promise<void> => {
      if (!outPre) return;
      lastWasiTarget = selEl?.value || lastWasiTarget;
      lastWasiArgs = argsEl?.value ?? '';
      if (lastWasiTarget === '__editor__' && !HR_WASM_BACKEND.isRustCompilerLoaded()) {
        await HR_WASM_BACKEND.ensureRustCompilerLoaded();
      }
      const mod = await resolveWasmModuleForExecution(lastWasiTarget, ctx.textarea.value);
      if (!mod) {
        outPre.style.color = '#b91c1c';
        outPre.textContent = `Failed to load or compile WebAssembly module: ${lastWasiTarget}`;
        return;
      }
      if (badgeSp) badgeSp.textContent = `${mod.name} • ${formatWasmByteSize(mod.bytes.byteLength)}`;
      const cliArgs = lastWasiArgs.trim() ? lastWasiArgs.trim().split(/\s+/) : [];
      const res = await executeWasiModuleHeadless(mod.bytes, mod.name, cliArgs, '/mnt/exfat');
      if (hexOnly) {
        outPre.style.color = '#003c74';
        outPre.textContent = `[${mod.name} • ${res.byteLength} B • exports: ${res.exports.join(', ') || 'none'}]\n${res.hexdump}`;
        return;
      }
      outPre.style.color = res.ok ? '#15803d' : '#b91c1c';
      const bodyOut = res.outputLines.length > 0 ? `${res.outputLines.join('\n')}\n` : '';
      outPre.textContent = `${bodyOut}[wasi] ${res.exitLabel} • ${res.byteLength} B • ${res.elapsedMs.toFixed(2)} ms`;
    };
    if (runBtnEl) runBtnEl.onclick = () => { void execMode(false); };
    if (hexBtnEl) hexBtnEl.onclick = () => { void execMode(true); };
    if (argsEl) {
      argsEl.onkeydown = (ev: KeyboardEvent) => {
        if (ev.key === 'Enter') { ev.preventDefault(); void execMode(false); }
      };
    }
    if (autoRun) void execMode(false);
  };

  return {
    renderImmediateTab,
    renderWasiTab,
    unbindConsoleAndRepl: () => {
      if (ctx.logLines) {
        if (typeof ctx.logLines.removeEventListener === 'function') {
          ctx.logLines.removeEventListener('keydown', onLogLinesKeydown);
          ctx.logLines.removeEventListener('click', onLogLinesClick);
        }
        BOUND_REPL_LOG_LISTENERS.delete(ctx.logLines);
        BOUND_DIAG_CLICK_LISTENERS.delete(ctx.logLines);
      }
    },
  };
}

export interface EditorMenuBarContext {
  body: HTMLElement;
  textarea: HTMLTextAreaElement;
  cursor: EditorCursor2DController;
  menuDropdown: HTMLElement | null;
  wm?: WindowManagerInterface;
  createNewProject: () => void;
  openFileDialog: () => void;
  saveFile: () => void;
  saveFileAsDialog: () => void;
  closeActiveFile: () => void;
  exportToUsbAndHub: () => void;
  toggleFindBar: () => void;
  showCodeBehind: () => void;
  showFormDesigner: () => void;
  toggleRawSyntaxMode: () => void;
  openImmediateRepl: () => void;
  openWasiRunner: () => void;
  runCompilation: (andDeploy: boolean, andRun?: boolean) => void;
  openAstTab: () => void;
  openPkgTab: () => void;
  runRustFormat: () => void;
  toggleBreakpoint: () => void;
  stepOver: () => void;
  stepInto: () => void;
  pauseDebugger: () => void;
  stopDebugger: () => void;
  showLocals: () => void;
  showCallStack: () => void;
  syncSyntaxView: () => void;
}

export function bindEditorMenuBarDropdown(ctx: EditorMenuBarContext): {
  closeMenuDropdown: () => void;
  unbindMenuEvents: () => void;
} {
  const menuActions: Record<string, Array<{ label: string; run: () => void }>> = {
    file: [
      { label: 'New HR Project (Ctrl+N)', run: ctx.createNewProject },
      { label: 'Open from Disk... (Ctrl+O)', run: ctx.openFileDialog },
      { label: 'Save to Disk (Ctrl+S)', run: ctx.saveFile },
      { label: 'Save As...', run: ctx.saveFileAsDialog },
      { label: 'Close File (Ctrl+W)', run: ctx.closeActiveFile },
      { label: 'Export .hrapp to USB (E:)', run: ctx.exportToUsbAndHub },
    ],
    edit: [
      {
        label: 'Undo (Ctrl+Z)',
        run: () => {
          const prev = ctx.cursor.undo(ctx.textarea.value);
          if (prev !== null) {
            ctx.textarea.value = prev;
            ctx.syncSyntaxView();
          }
        },
      },
      {
        label: 'Redo (Ctrl+Y)',
        run: () => {
          const next = ctx.cursor.redo(ctx.textarea.value);
          if (next !== null) {
            ctx.textarea.value = next;
            ctx.syncSyntaxView();
          }
        },
      },
      {
        label: 'Cut (Ctrl+X)',
        run: () => {
          const cutText = ClipboardManager.cutFromEditor(ctx.textarea, ctx.cursor);
          if (cutText) {
            ctx.syncSyntaxView();
            ctx.wm?.notify(`Cut ${cutText.length} chars to clipboard`, 'info', 'HR-Code 6.0');
          }
        },
      },
      {
        label: 'Copy (Ctrl+C)',
        run: () => {
          const copied = ClipboardManager.copyFromEditor(ctx.textarea, ctx.cursor, false);
          if (copied) {
            ctx.wm?.notify(`Copied ${copied.length} chars to clipboard`, 'info', 'HR-Code 6.0');
          }
        },
      },
      {
        label: 'Paste (Ctrl+V)',
        run: () => {
          const pasted = ClipboardManager.pasteIntoEditor(ctx.textarea, ctx.cursor);
          if (pasted) {
            ctx.syncSyntaxView();
            ctx.wm?.notify(`Pasted ${pasted.length} chars from clipboard`, 'info', 'HR-Code 6.0');
          } else {
            ctx.wm?.notify('Clipboard is empty', 'info', 'HR-Code 6.0');
          }
        },
      },
      { label: 'Find in File (Ctrl+F)', run: ctx.toggleFindBar },
    ],
    view: [
      { label: 'Code-Behind (Form1.hr)', run: ctx.showCodeBehind },
      { label: 'Form Designer (Form1.frm)', run: ctx.showFormDesigner },
      { label: 'Toggle Syntax / Raw Editor', run: ctx.toggleRawSyntaxMode },
      { label: 'Immediate REPL Console', run: ctx.openImmediateRepl },
      { label: 'WASI / .wasm Runner', run: ctx.openWasiRunner },
    ],
    project: [
      { label: 'Compile & Verify .wasm (Ctrl+B)', run: () => ctx.runCompilation(false, false) },
      { label: 'Build & Deploy to Desktop (Ctrl+D)', run: () => ctx.runCompilation(true, false) },
      { label: 'Inspect AST / LLVM IR', run: ctx.openAstTab },
      { label: 'Inspect .hrapp Package', run: ctx.openPkgTab },
    ],
    format: [{ label: 'Format HR-Lang Source (Rust AST)', run: ctx.runRustFormat }],
    debug: [
      { label: 'Toggle Breakpoint (F9)', run: ctx.toggleBreakpoint },
      { label: 'Step Over (F10)', run: ctx.stepOver },
      { label: 'Step Into (F11)', run: ctx.stepInto },
      { label: 'Pause at Handler', run: ctx.pauseDebugger },
      { label: 'Stop Debugging', run: ctx.stopDebugger },
      { label: 'Locals & Watch', run: ctx.showLocals },
      { label: 'Call Stack', run: ctx.showCallStack },
    ],
    run: [
      { label: 'Start / Continue (F5)', run: () => ctx.runCompilation(false, true) },
      { label: 'Run in WASI Runtime', run: ctx.openWasiRunner },
      { label: 'Compile Only (Ctrl+B)', run: () => ctx.runCompilation(false, false) },
      { label: 'Deploy & Launch (Ctrl+D)', run: () => ctx.runCompilation(true, false) },
    ],
    help: [
      { label: 'AST & Operator Summary', run: ctx.openAstTab },
      {
        label: 'Insert == Operator',
        run: () => {
          ctx.textarea.value = ctx.cursor.insertText(ctx.textarea.value, ` ${HR_EQ_OPERATOR} `);
          ctx.syncSyntaxView();
        },
      },
      {
        label: 'Insert != Operator',
        run: () => {
          ctx.textarea.value = ctx.cursor.insertText(ctx.textarea.value, ` ${HR_NEQ_OPERATOR} `);
          ctx.syncSyntaxView();
        },
      },
    ],
  };

  let openMenuKey = '';
  const edTriggers: HTMLElement[] = [];
  const syncEdTrigger = (el: HTMLElement, hovered: boolean): void => {
    const k = (el.getAttribute('data-ed-menu') || '').toLowerCase();
    const active = openMenuKey !== '' && openMenuKey === k;
    el.classList.toggle('menu-open', active);
    if (hovered || active) {
      applySolidSurface(el, '#316ac5');
      el.style.color = '#ffffff';
    } else {
      el.style.backgroundImage = '';
      el.style.backgroundColor = 'transparent';
      el.style.color = '#000000';
    }
  };
  const closeMenuDropdown = (): void => {
    openMenuKey = '';
    if (ctx.menuDropdown) ctx.menuDropdown.style.display = 'none';
    edTriggers.forEach(t => syncEdTrigger(t, false));
  };

  const openEdMenu = (spanEl: HTMLElement, key: string): void => {
    const items = menuActions[key];
    if (!items || !ctx.menuDropdown) return;
    openMenuKey = key;
    edTriggers.forEach(t => syncEdTrigger(t, t === spanEl));
    ctx.menuDropdown.style.left = `${Math.max(6, spanEl.offsetLeft || 18)}px`;
    ctx.menuDropdown.style.display = 'block';
    applySolidSurface(ctx.menuDropdown, '#ffffff');
    ctx.menuDropdown.innerHTML = items
      .map(
        (item, idx) =>
          `<div data-ed-menu-idx="${idx}" style="padding:3px 10px;cursor:pointer;white-space:nowrap;border-bottom:1px solid #f1f5f9;color:#000000;background-color:#ffffff;">${escapeHtmlFast(item.label)}</div>`
      )
      .join('');
    ctx.menuDropdown.querySelectorAll('[data-ed-menu-idx]').forEach(rowEl => {
      const r = rowEl as HTMLElement;
      applySolidSurface(r, '#ffffff');
      r.onmouseenter = () => {
        applySolidSurface(r, '#316ac5');
        r.style.color = '#ffffff';
      };
      r.onmouseleave = () => {
        applySolidSurface(r, '#ffffff');
        r.style.color = '#000000';
      };
      r.onclick = (ev: MouseEvent) => {
        ev.stopPropagation();
        const idx = parseInt(r.getAttribute('data-ed-menu-idx') || '0', 10);
        closeMenuDropdown();
        items[idx]?.run();
      };
    });
  };

  ctx.body.querySelectorAll('[data-ed-menu]').forEach(el => {
    const spanEl = el as HTMLElement;
    const key = (spanEl.getAttribute('data-ed-menu') || '').toLowerCase();
    edTriggers.push(spanEl);
    spanEl.style.padding = '1px 5px';
    spanEl.onmouseenter = () => {
      if (openMenuKey && openMenuKey !== key && ctx.menuDropdown?.style.display !== 'none') {
        openEdMenu(spanEl, key);
      } else {
        syncEdTrigger(spanEl, true);
      }
    };
    spanEl.onmouseleave = () => syncEdTrigger(spanEl, false);
    spanEl.onclick = (e: MouseEvent) => {
      e.stopPropagation();
      if (openMenuKey === key && ctx.menuDropdown && ctx.menuDropdown.style.display !== 'none') {
        closeMenuDropdown();
        syncEdTrigger(spanEl, true);
        return;
      }
      openEdMenu(spanEl, key);
    };
  });

  const onOutsideClickCloseMenu = (e: MouseEvent): void => {
    const tgt = e.target as HTMLElement | null;
    if (
      openMenuKey &&
      !tgt?.closest('#ed-menubar-dropdown') &&
      !tgt?.closest('[data-ed-menu]')
    ) {
      closeMenuDropdown();
    }
  };
  const onEscCloseMenu = (e: KeyboardEvent): void => {
    if (e.key === 'Escape' && openMenuKey) {
      e.preventDefault();
      e.stopPropagation();
      closeMenuDropdown();
    }
  };
  if (typeof ctx.body.addEventListener === 'function') {
    ctx.body.addEventListener('click', onOutsideClickCloseMenu);
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('mousedown', onOutsideClickCloseMenu, true);
    document.addEventListener('click', onOutsideClickCloseMenu);
    document.addEventListener('keydown', onEscCloseMenu, true);
  }

  return {
    closeMenuDropdown,
    unbindMenuEvents: () => {
      if (typeof ctx.body.removeEventListener === 'function') {
        ctx.body.removeEventListener('click', onOutsideClickCloseMenu);
      }
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('mousedown', onOutsideClickCloseMenu, true);
        document.removeEventListener('click', onOutsideClickCloseMenu);
        document.removeEventListener('keydown', onEscCloseMenu, true);
      }
    },
  };
}

const USER_SAVED_EXFAT_PATHS = new Set<string>();
const HIDDEN_BINARY_DISK_NAMES: ReadonlySet<string> = new Set([
  'servo',
  'desktop_shell.html',
  'hr_frontend.wasm',
  'DejaVuSans.ttf',
  'DejaVuSansMono.ttf',
  'DejaVuSerif.ttf',
  'Symbola.ttf',
  'logo.png',
]);

export function refreshEditorDiskSelect(selectEl: HTMLSelectElement | null, activePath: string): void {
  if (!selectEl || typeof document === 'undefined' || typeof document.createElement !== 'function') return;
  const existing = new Set<string>();
  for (const opt of Array.from(selectEl.options || [])) existing.add(opt.value);
  const roots: ReadonlyArray<[string, string]> = [
    ['/mnt/exfat', 'C:\\'],
    ['/mnt/usb', 'E:\\'],
    ['/home', '~/'],
  ];
  for (const [dir, prefix] of roots) {
    for (const entry of VFS_INSTANCE.listDirectory(dir)) {
      if (entry.type !== 'file' || HIDDEN_BINARY_DISK_NAMES.has(entry.name) || entry.name.startsWith('.')) continue;
      if (!/\.(?:hr|frm|hrapp|wasm|txt|md|json|ts|js|conf|ini)$/i.test(entry.name)) continue;
      const full = `${dir}/${entry.name}`;
      if (existing.has(full)) continue;
      existing.add(full);
      const opt = document.createElement('option');
      opt.value = full;
      opt.textContent = `${prefix}${entry.name}`;
      selectEl.appendChild(opt);
    }
  }
  if (activePath && !existing.has(activePath)) {
    const opt = document.createElement('option');
    opt.value = activePath;
    opt.textContent = activePath.startsWith('/mnt/exfat/')
      ? `C:\\${activePath.slice(11)}`
      : activePath.startsWith('/mnt/usb/')
        ? `E:\\${activePath.slice(9)} (USB)`
        : activePath;
    selectEl.appendChild(opt);
  }
  if (activePath) selectEl.value = activePath;
}

export async function readEditorDiskFileAsync(
  filePath: string,
  fallbackSamples: Record<string, string>
): Promise<string | null> {
  const hrFs = typeof window !== 'undefined' ? window.hrOs?.fs : undefined;
  const local = (hrFs ? hrFs.readFile(filePath) : null) ?? EXFAT_SERVICE.readFile(filePath) ?? VFS_INSTANCE.readFile(filePath);
  const decoded =
    local === null || local === undefined
      ? ''
      : typeof local === 'string'
        ? local
        : new TextDecoder().decode(local);
  if (filePath.startsWith('/mnt/exfat/') && isKernelExfatMounted() && !USER_SAVED_EXFAT_PATHS.has(filePath)) {
    const vfsNode = VFS_INSTANCE.resolvePath(filePath);
    if (decoded.length === 0 || (vfsNode && vfsNode.type === 'file' && vfsNode.size > decoded.length + 16)) {
      const kern = await readKernelExfatTextAsync(filePath);
      if (kern !== null && kern.length > 0) return kern;
    }
  }
  if (decoded.length > 0) return decoded;
  if (filePath.startsWith('/mnt/exfat/')) {
    const kern = await readKernelExfatTextAsync(filePath);
    if (kern !== null && kern.length > 0) return kern;
  }
  if (filePath === '/mnt/exfat/hr_staff.hr') return fallbackSamples.directory || '';
  if (filePath === '/mnt/exfat/hr_synth.hr') return fallbackSamples.synth || '';
  if (filePath === '/mnt/exfat/hr_pixel.hr') return fallbackSamples.pixel || '';
  if (filePath === '/mnt/exfat/hr_counter.hr') return fallbackSamples.counter || '';
  return local !== null && local !== undefined ? decoded : null;
}

export function bindEditorPaneSplitters(body: HTMLElement): void {
  if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') return;
  const consoleSplit = body.querySelector('#ed-console-splitter') as HTMLElement | null;
  const consoleEl = body.querySelector('#ed-console') as HTMLElement | null;
  if (consoleSplit && consoleEl) {
    consoleSplit.onmousedown = (e: MouseEvent) => {
      if (typeof e.button === 'number' && e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      const startY = e.clientY;
      const startH = consoleEl.offsetHeight || parseInt(consoleEl.style.height || '116', 10) || 116;
      if (document.body?.style) document.body.style.cursor = 'ns-resize';
      const onMove = (mv: MouseEvent): void => {
        const nextH = Math.max(68, Math.min(280, startH - (mv.clientY - startY)));
        consoleEl.style.height = `${nextH}px`;
        consoleEl.style.flex = `0 0 ${nextH}px`;
      };
      const onUp = (): void => {
        if (document.body?.style) document.body.style.cursor = '';
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
  }
  const dockSplit = body.querySelector('#ed-dock-splitter') as HTMLElement | null;
  const dockEl = body.querySelector('#vs6-right-dock') as HTMLElement | null;
  if (dockSplit && dockEl) {
    dockSplit.onmousedown = (e: MouseEvent) => {
      if (typeof e.button === 'number' && e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      const startX = e.clientX;
      const startW = dockEl.offsetWidth || parseInt(dockEl.style.width || '154', 10) || 154;
      if (document.body?.style) document.body.style.cursor = 'ew-resize';
      const onMove = (mv: MouseEvent): void => {
        const nextW = Math.max(110, Math.min(280, startW - (mv.clientX - startX)));
        dockEl.style.width = `${nextW}px`;
        dockEl.style.flex = `0 0 ${nextW}px`;
      };
      const onUp = (): void => {
        if (document.body?.style) document.body.style.cursor = '';
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
  }
}
