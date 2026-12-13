/**
 * HR-Code 6.0 — Forms Designer, Auto-Forward RPC Bridge & HR-Lang Step Debugger
 * =============================================================================
 * Provides:
 * 1. Classic HR-Code 6.0 toolbar SVG icon set (`VS6_SVG_ICONS`) with
 *    zero third-party logos or wordy button clutter.
 * 2. Visual Form Designer model (`VsFormModel`, `VsFormControl`) that compiles visual
 *    forms into an HTML5 + CSS3 + TypeScript UI layer with automatic event forwarding
 *    to the underlying HR-Lang code-behind (`Form1.hr`).
 * 3. In-OS HR-Lang Line-by-Line Debugger (`HR_DEBUG_ENGINE`) supporting breakpoints,
 *    OS kernel process state transitions (`TRACED (BKPT)` in `MEM_PROC_TABLE`),
 *    single-stepping (`Step Into` / `Step Over`), `Continue`, `Stop`, live `Locals`
 *    inspection, and `Call Stack` frames.
 */

import { HR_HOST_SDK } from './hr_host_sdk';
import { EXFAT_SERVICE } from './exfat_service';
import { VFS_INSTANCE } from './vfs';
import { HR_WASM_BACKEND } from './hr_wasm_backend';
import { escapeHtmlFast } from './hr_syntax';
import { exportCommonJsSymbols } from './types';
import {
  VS6_SVG_ICONS,
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsFormControl,
  VsFormModel,
  createDefaultVsFormModel,
  ensureCodeBehindHandler,
  findHrHandlerLine,
  getSelectedControlIds,
  renameControlReferencesInHrSource,
  syncFormControlsIntoHrSource,
  syncFormMetadataIntoHrSource,
  syncFormModelFromHrSource,
} from './hr_debugger_theme';
export {
  VS6_SVG_ICONS,
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsFormControl,
  VsFormModel,
  createDefaultVsFormModel,
  ensureCodeBehindHandler,
  findHrHandlerLine,
  getSelectedControlIds,
  renameControlReferencesInHrSource,
  syncFormControlsIntoHrSource,
  syncFormMetadataIntoHrSource,
  syncFormModelFromHrSource,
};

export enum VsViewMode {
  FormDesigner = 'form',
  CodeBehind = 'code',
}

export enum VsDebugState {
  Design = 'design',
  Running = 'run',
  PausedAtBreakpoint = 'break',
}

export interface HrDebugVariable {
  name: string;
  value: string;
  hrType: string;
  scope: string;
}

export interface HrDebugStackFrame {
  frameIndex: number;
  functionName: string;
  fileName: string;
  lineNumber: number;
  sourcePreview: string;
  ipcOrigin: string;
}

export interface HrDebugStepLine {
  lineNumber: number;
  rawLine: string;
  kind: 'assign' | 'ui_update' | 'vfs_write' | 'notify' | 'return';
  varName?: string;
  delta?: number;
  resetToZero?: boolean;
  targetControlId?: string;
}

/**
 * Renders the HR-Code 6.0 Debugger `Locals & Watch` inspection table with HTML escaping.
 */
export function renderVs6LocalsHtml(
  locals: HrDebugVariable[],
  state: VsDebugState,
  pausedLine: number | null,
  breakpoints: number[]
): string {
  const isPaused = state === VsDebugState.PausedAtBreakpoint;
  const stateBanner = isPaused
    ? `<span style="color:${VS6_THEME_CONSTANTS.INK_WARN};font-weight:bold;">[BREAKPOINT PAUSED @ Line ${pausedLine} &#8226; TRACED (BKPT)]</span>`
    : `<span style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">[State: ${escapeHtmlFast(state.toUpperCase())} &#8226; Breakpoints: ${
        breakpoints.length > 0 ? breakpoints.map(b => 'Ln ' + b).join(', ') : 'None (Click gutter or F9)'
      }]</span>`;
  const bannerBg = isPaused ? VS6_THEME_CONSTANTS.BG_WARN_BANNER : '#f1f5f9';

  const rows = locals
    .map(
      (v, rowIdx) =>
        `<div style="display:flex;background-color:${rowIdx % 2 === 1 ? '#f8fafc' : '#ffffff'};border-bottom:1px solid #e2e8f0;padding:0 3px;line-height:1.25;">` +
        `<span style="width:110px;color:${VS6_THEME_CONSTANTS.INK_ACCENT_BLUE};font-weight:bold;">${escapeHtmlFast(v.name)}</span>` +
        `<span style="width:136px;color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;font-variant-numeric:tabular-nums;">${escapeHtmlFast(v.value)}</span>` +
        `<span style="width:86px;color:${VS6_THEME_CONSTANTS.INK_INFO};">${escapeHtmlFast(v.hrType)}</span>` +
        `<span style="flex:1;color:${VS6_THEME_CONSTANTS.INK_MUTED};">${escapeHtmlFast(v.scope)}</span>` +
        `</div>`
    )
    .join('');

  return (
    `<div style="background-color:${bannerBg};border-bottom:1px solid #cbd5e1;padding:0 3px;display:flex;justify-content:space-between;align-items:center;line-height:1.22;">` +
    `${stateBanner}` +
    `<span style="color:${VS6_THEME_CONSTANTS.INK_MUTED};font-family:DejaVu Sans,sans-serif;font-size:9px;white-space:nowrap;">F9: Bkpt &#8226; F10: Step &#8226; F5: Continue</span>` +
    `</div>` +
    `<div style="display:flex;background-color:${VS6_THEME_CONSTANTS.BG_GUTTER};color:${VS6_THEME_CONSTANTS.INK_PRIMARY};border-bottom:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};padding:0 3px;font-family:DejaVu Sans,sans-serif;font-size:9px;font-weight:bold;line-height:1.25;">` +
    `<span style="width:110px;">Expression</span><span style="width:136px;">Value</span><span style="width:86px;">HR Type</span><span style="flex:1;">Context</span>` +
    `</div>` +
    `${rows}`
  );
}

/**
 * Renders the HR-Code 6.0 Debugger `Call Stack` inspection table with HTML escaping.
 */
export function renderVs6CallStackHtml(frames: HrDebugStackFrame[], breakpoints: number[]): string {
  if (frames.length === 0) {
    return (
      `<div style="color:${VS6_THEME_CONSTANTS.INK_MUTED};">[Call Stack Idle] Set a breakpoint on an HR-Lang function (click left gutter or press F9) and trigger an event or click Run (F5) to inspect live stack frames.</div>` +
      `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};font-weight:bold;margin-top:2px;">Configured Breakpoints: ${
        breakpoints.length > 0 ? breakpoints.map(b => 'Line ' + b).join(', ') : 'None'
      }</div>`
    );
  }
  return frames
    .map(
      (f, rowIdx) =>
        `<div style="display:flex;gap:8px;background-color:${rowIdx % 2 === 1 ? '#f8fafc' : '#ffffff'};border-bottom:1px solid #e2e8f0;padding:1px 3px;line-height:1.38;">` +
        `<span style="color:${VS6_THEME_CONSTANTS.INK_WARN};font-weight:bold;">#${f.frameIndex}</span>` +
        `<span style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">${escapeHtmlFast(f.functionName)}</span>` +
        `<span style="color:${VS6_THEME_CONSTANTS.INK_INFO};font-variant-numeric:tabular-nums;">Line ${f.lineNumber}</span>` +
        `<span style="color:${VS6_THEME_CONSTANTS.INK_PRIMARY};flex:1;">${escapeHtmlFast(f.sourcePreview)}</span>` +
        `<span style="color:${VS6_THEME_CONSTANTS.INK_MUTED};">${escapeHtmlFast(f.ipcOrigin)}</span>` +
        `</div>`
    )
    .join('');
}

/**
 * In-OS HR-Lang Step-By-Step Debugger Engine (`HR_DEBUG_ENGINE`).
 * Supports setting breakpoints on HR-Lang lines, pausing execution when an
 * auto-forwarded UI event hits a breakpoint, transitioning the OS process in
 * `MEM_PROC_TABLE` to `TRACED (BKPT)`, inspecting live `Locals` & `Call Stack`,
 * and single-stepping (`F10`/`F11`) or continuing (`F5`) execution.
 */
export class HrDebuggerEngine {
  private breakpoints = new Set<number>();
  private state: VsDebugState = VsDebugState.Design;
  private activeAppId: string = 'app-hr_counter';
  private activeFunction: string = 'CommandInc_Click';
  private activeSenderId: string = 'btn-inc';
  private currentLine: number | null = null;
  private stepQueue: HrDebugStepLine[] = [];
  private stepCursor: number = 0;
  private activeSourceCode: string = '';
  private callerStack: Array<{
    fnName: string;
    callSiteLine: number;
    stepQueue: HrDebugStepLine[];
    stepCursor: number;
  }> = [];
  private targetReturnVal: number = 0;
  private runtimeVars = new Map<string, { value: string; hrType: string; scope: string }>();
  private onStateChangeCallbacks: Array<() => void> = [];
  private pendingUiCommit: (() => void) | null = null;

  constructor() {
    this.resetVariables();
  }

  private resetVariables(): void {
    this.runtimeVars.clear();
    this.runtimeVars.set('state_count', { value: '0', hrType: 'd-_-b', scope: 'Module (Form1.hr)' });
    this.runtimeVars.set('next_val', { value: '0', hrType: 'd-_-b', scope: 'Local' });
    this.runtimeVars.set('sender', { value: `"${this.activeSenderId}"`, hrType: '$_$', scope: 'Param' });
    this.runtimeVars.set('ipc_port', { value: '3 (HR Local Server)', hrType: 'd-_-b', scope: 'Kernel IPC' });
  }

  public onStateChange(cb: () => void): () => void {
    if (!this.onStateChangeCallbacks.includes(cb)) {
      this.onStateChangeCallbacks.push(cb);
    }
    return () => {
      const idx = this.onStateChangeCallbacks.indexOf(cb);
      if (idx !== -1) {
        this.onStateChangeCallbacks.splice(idx, 1);
      }
    };
  }

  private notifyListeners(): void {
    for (const cb of [...this.onStateChangeCallbacks]) {
      try {
        cb();
      } catch (cbErr) {
        console.warn('[HR_DEBUG_ENGINE] Listener error:', cbErr);
      }
    }
  }

  public getState(): VsDebugState {
    return this.state;
  }

  public getCurrentLine(): number | null {
    return this.currentLine;
  }

  public getBreakpoints(): number[] {
    return Array.from(this.breakpoints).sort((a, b) => a - b);
  }

  public hasBreakpoint(line: number): boolean {
    return this.breakpoints.has(line);
  }

  public toggleBreakpoint(line: number): boolean {
    try {
      HR_WASM_BACKEND.vs6ToggleBreakpoint(line);
    } catch (bkptErr) {
      console.warn('[HR_DEBUG_ENGINE] vs6ToggleBreakpoint warning:', bkptErr);
    }
    if (this.breakpoints.has(line)) {
      this.breakpoints.delete(line);
      this.notifyListeners();
      return false;
    } else {
      this.breakpoints.add(line);
      this.notifyListeners();
      return true;
    }
  }

  public setBreakpoint(line: number, enabled: boolean): void {
    try {
      const hasInWasm = HR_WASM_BACKEND.vs6HasBreakpoint(line);
      if (enabled !== hasInWasm) {
        HR_WASM_BACKEND.vs6ToggleBreakpoint(line);
      }
    } catch (setBkptErr) {
      console.warn('[HR_DEBUG_ENGINE] setBreakpoint warning:', setBkptErr);
    }
    if (enabled) this.breakpoints.add(line);
    else this.breakpoints.delete(line);
    this.notifyListeners();
  }

  public getLocals(): HrDebugVariable[] {
    const out: HrDebugVariable[] = [];
    this.runtimeVars.forEach((v, k) => {
      out.push({ name: k, value: v.value, hrType: v.hrType, scope: v.scope });
    });
    return out;
  }

  public getCallStack(sourceCode: string): HrDebugStackFrame[] {
    if (this.state !== VsDebugState.PausedAtBreakpoint || this.currentLine === null) {
      return [];
    }
    const lines = (sourceCode || this.activeSourceCode || '').split('\n');
    const rawLine = (lines[this.currentLine - 1] || '').trim();
    const frames: HrDebugStackFrame[] = [
      {
        frameIndex: 0,
        functionName: `Form1.hr!${this.activeFunction}`,
        fileName: VS6_THEME_CONSTANTS.CODE_FILE,
        lineNumber: this.currentLine,
        sourcePreview: rawLine,
        ipcOrigin:
          this.callerStack.length > 0
            ? `Called from Form1.hr!${this.callerStack[this.callerStack.length - 1].fnName}`
            : `IPC Auto-Forward <- Form1.${this.activeSenderId}.onclick`,
      },
    ];
    for (let i = this.callerStack.length - 1; i >= 0; i--) {
      const caller = this.callerStack[i];
      frames.push({
        frameIndex: frames.length,
        functionName: `Form1.hr!${caller.fnName}`,
        fileName: VS6_THEME_CONSTANTS.CODE_FILE,
        lineNumber: caller.callSiteLine,
        sourcePreview: (lines[caller.callSiteLine - 1] || '').trim(),
        ipcOrigin: i === 0 ? `IPC Auto-Forward <- Form1.${this.activeSenderId}.onclick` : 'HR Call Frame',
      });
    }
    frames.push({
      frameIndex: frames.length,
      functionName: 'hr_local_server!dispatch_event_rpc',
      fileName: 'hr_sdk.ts',
      lineNumber: 210,
      sourcePreview: 'window.hrOs.ipc.invokeHr(handlerName, sender)',
      ipcOrigin: 'Ring 3 Sandboxed Container Bridge',
    });
    return frames;
  }

  /**
   * Parses the target HR-Lang function (`cook <fnName>`) in `sourceCode` and
   * checks whether any line in that function (or any active breakpoint in the file)
   * should pause execution before committing `uiCommit`.
   */
  public interceptOrExecuteEvent(
    appId: string,
    fnName: string,
    senderId: string,
    currentCount: number,
    delta: number,
    sourceCode: string,
    uiCommit: (newCount: number, logMsg: string) => void
  ): boolean {
    this.activeAppId = appId;
    this.activeFunction = fnName;
    this.activeSenderId = senderId;
    this.activeSourceCode = sourceCode || '';
    this.callerStack = [];
    this.runtimeVars.set('state_count', { value: String(currentCount), hrType: 'd-_-b', scope: 'Module (Form1.hr)' });
    this.runtimeVars.set('next_val', { value: String(currentCount), hrType: 'd-_-b', scope: 'Local' });
    this.runtimeVars.set('sender', { value: `"${senderId}"`, hrType: '$_$', scope: 'Param' });

    const lines = (sourceCode || '').replace(/\r\n/g, '\n').split('\n');
    let fnStartIdx = lines.findIndex(l => l.includes(`cook ${fnName}`));
    if (fnStartIdx === -1) {
      fnStartIdx = lines.findIndex(l => l.trim().startsWith('cook '));
    }

    const steps: HrDebugStepLine[] = [];
    if (fnStartIdx !== -1) {
      for (let i = fnStartIdx; i < Math.min(lines.length, fnStartIdx + 12); i++) {
        const trimmed = lines[i].trim();
        if (!trimmed || trimmed.startsWith('~//~')) continue;
        const ln = i + 1;
        if (trimmed.startsWith('cook ')) {
          continue;
        }
        if (trimmed === '{owo}' || trimmed === '}') {
          break;
        }
        const isRet = trimmed.startsWith('cooked ');
        const isUi = trimmed.includes('ui_set_text');
        steps.push({
          lineNumber: ln,
          rawLine: trimmed,
          kind: isRet ? 'return' : isUi ? 'ui_update' : 'assign',
          delta,
        });
      }
    }

    if (steps.length === 0) {
      const fallbackLine = Math.max(1, lines.length - 2);
      steps.push({
        lineNumber: fallbackLine,
        rawLine: `cooked ${currentCount + delta} >_<`,
        kind: 'return',
        delta,
      });
    }

    // Compile and evaluate the actual Form1.hr handler in WebAssembly via HR_WASM_BACKEND
    let computedTargetVal = delta === 0 ? 0 : currentCount + delta;
    try {
      if (sourceCode && sourceCode.trim().length > 0) {
        const wasmMod = HR_WASM_BACKEND.compileAndInstantiate(sourceCode);
        if (wasmMod.report.success && wasmMod.instance && wasmMod.report.functions.includes(fnName)) {
          wasmMod.setGlobalStateCount(currentCount);
          computedTargetVal = wasmMod.invokeHandler(fnName, 1);
        }
      }
    } catch (wasmEvalErr) {
      console.warn('[HR_DEBUG_ENGINE] WASM handler evaluation fallback:', wasmEvalErr);
    }
    const effectiveDelta = delta === 0 && computedTargetVal === 0 ? 0 : computedTargetVal - currentCount;
    this.targetReturnVal = computedTargetVal;

    // Check if any breakpoint is set in the file
    if (this.breakpoints.size > 0) {
      const matchingStepIdx = steps.findIndex(s => this.breakpoints.has(s.lineNumber));
      const startIdx = matchingStepIdx !== -1 ? matchingStepIdx : 0;
      const targetBkptLine = matchingStepIdx !== -1
        ? steps[matchingStepIdx].lineNumber
        : Array.from(this.breakpoints)[0];

      this.stepQueue = steps;
      this.stepCursor = startIdx;
      this.currentLine = targetBkptLine;
      this.state = VsDebugState.PausedAtBreakpoint;
      const targetVal = this.targetReturnVal;
      this.pendingUiCommit = () => {
        uiCommit(targetVal, `[DEBUGGER RESUMED] ${fnName} -> ${targetVal}`);
      };

      // Transition kernel process state in MEM_PROC_TABLE to TRACED (BKPT) and dispatch to vs6_backend.wasm
      try {
        HR_WASM_BACKEND.vs6DispatchFormEvent(targetBkptLine, effectiveDelta);
        HR_HOST_SDK.sys.setProcessState(appId, VS6_THEME_CONSTANTS.KERNEL_STATE_TRACED);
      } catch (dispErr) {
        console.warn('[HR_DEBUG_ENGINE] vs6DispatchFormEvent pause warning:', dispErr);
      }

      this.notifyListeners();
      return true; // Execution paused at breakpoint!
    }

    // No breakpoint active: execute immediately via vs6_backend.wasm + HR_WASM_BACKEND
    try {
      HR_WASM_BACKEND.vs6DispatchFormEvent(steps[0]?.lineNumber || 1, effectiveDelta);
    } catch (immErr) {
      console.warn('[HR_DEBUG_ENGINE] vs6DispatchFormEvent immediate warning:', immErr);
    }
    const finalCount = this.targetReturnVal;
    this.runtimeVars.set('next_val', { value: String(finalCount), hrType: 'd-_-b', scope: 'Local' });
    this.runtimeVars.set('state_count', { value: String(finalCount), hrType: 'd-_-b', scope: 'Module (Form1.hr)' });
    this.state = VsDebugState.Running;
    uiCommit(finalCount, `[HR WASM SERVER] ${fnName}(sender="${senderId}") -> ${finalCount}`);
    this.notifyListeners();
    return false;
  }

  /**
   * Single-steps one HR-Lang statement (`F10 Step Over` / `F11 Step Into`) when paused at a breakpoint.
   */
  public stepNext(): { finished: boolean; line: number | null; message: string } {
    if (this.state !== VsDebugState.PausedAtBreakpoint || this.stepQueue.length === 0) {
      return { finished: true, line: null, message: 'No active breakpoint frame to step.' };
    }

    try {
      HR_WASM_BACKEND.vs6DebugStep();
    } catch (stepErr) {
      console.warn('[HR_DEBUG_ENGINE] vs6DebugStep warning:', stepErr);
    }
    const curStep = this.stepQueue[this.stepCursor];
    const nextVal = this.targetReturnVal;

    if (curStep) {
      if (curStep.rawLine.includes('next_val')) {
        this.runtimeVars.set('next_val', { value: String(nextVal), hrType: 'd-_-b', scope: 'Local' });
      } else if (curStep.rawLine.includes('state_count')) {
        this.runtimeVars.set('state_count', { value: String(nextVal), hrType: 'd-_-b', scope: 'Module (Form1.hr)' });
      } else if (curStep.rawLine.includes('vfs_sync')) {
        EXFAT_SERVICE.sync();
        VFS_INSTANCE.writeFile('/home/counter_state.json', JSON.stringify({ count: nextVal }));
      }
    }

    this.stepCursor++;
    if (this.stepCursor < this.stepQueue.length) {
      this.currentLine = this.stepQueue[this.stepCursor].lineNumber;
      this.notifyListeners();
      return {
        finished: false,
        line: this.currentLine,
        message: `Stepped to line ${this.currentLine}: ${this.stepQueue[this.stepCursor].rawLine}`,
      };
    }

    while (this.callerStack.length > 0) {
      const parent = this.callerStack.pop()!;
      this.activeFunction = parent.fnName;
      this.stepQueue = parent.stepQueue;
      this.stepCursor = parent.stepCursor;
      if (this.stepCursor < this.stepQueue.length) {
        this.currentLine = this.stepQueue[this.stepCursor].lineNumber;
        this.notifyListeners();
        return {
          finished: false,
          line: this.currentLine,
          message: `Returned to ${this.activeFunction} at line ${this.currentLine}`,
        };
      }
    }

    // Reached end of top-level HR-Lang handler: commit UI update and return to RUNNING
    return this.continueExecution();
  }

  /**
   * Steps INTO any user-defined `cook <callee>` function called on the current paused line (`F11`),
   * pushing a return frame onto `callerStack`; otherwise steps one statement (`stepNext`).
   */
  public stepInto(sourceCode?: string): { finished: boolean; line: number | null; message: string } {
    if (this.state !== VsDebugState.PausedAtBreakpoint || this.stepQueue.length === 0) {
      return { finished: true, line: null, message: 'No active breakpoint frame to step into.' };
    }
    const src = sourceCode || this.activeSourceCode || '';
    if (sourceCode) this.activeSourceCode = sourceCode;
    const curStep = this.stepQueue[this.stepCursor];
    if (curStep && src) {
      const lines = src.replace(/\r\n/g, '\n').split('\n');
      const declaredFns: Array<{ name: string; startIdx: number }> = [];
      for (let i = 0; i < lines.length; i++) {
        const m = /^\s*cook\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(lines[i]);
        if (m && m[1] !== this.activeFunction) {
          declaredFns.push({ name: m[1], startIdx: i });
        }
      }
      for (const fnSpec of declaredFns) {
        const callRe = new RegExp(`\\b${fnSpec.name}\\b`);
        if (callRe.test(curStep.rawLine)) {
          const calleeSteps: HrDebugStepLine[] = [];
          for (let j = fnSpec.startIdx + 1; j < Math.min(lines.length, fnSpec.startIdx + 24); j++) {
            const trimmed = lines[j].trim();
            if (!trimmed || trimmed.startsWith('~//~')) continue;
            if (trimmed === '{owo}' || trimmed === '}') break;
            calleeSteps.push({
              lineNumber: j + 1,
              rawLine: trimmed,
              kind: trimmed.startsWith('cooked ') ? 'return' : 'assign',
              delta: curStep.delta,
            });
          }
          if (calleeSteps.length > 0) {
            this.callerStack.push({
              fnName: this.activeFunction,
              callSiteLine: curStep.lineNumber,
              stepQueue: this.stepQueue,
              stepCursor: this.stepCursor + 1,
            });
            this.activeFunction = fnSpec.name;
            this.stepQueue = calleeSteps;
            this.stepCursor = 0;
            this.currentLine = calleeSteps[0].lineNumber;
            this.notifyListeners();
            return {
              finished: false,
              line: this.currentLine,
              message: `Stepped into ${fnSpec.name}() at line ${this.currentLine}`,
            };
          }
        }
      }
    }
    return this.stepNext();
  }

  /**
   * Resumes execution from a paused breakpoint (`F5 Continue`), committing pending state mutations
   * and restoring the OS process in `MEM_PROC_TABLE` to `RUNNING`.
   */
  public continueExecution(): { finished: boolean; line: number | null; message: string } {
    const fnName = this.activeFunction;
    const finalVal = this.targetReturnVal;
    this.runtimeVars.set('next_val', { value: String(finalVal), hrType: 'd-_-b', scope: 'Local' });
    this.runtimeVars.set('state_count', { value: String(finalVal), hrType: 'd-_-b', scope: 'Module (Form1.hr)' });

    this.state = VsDebugState.Running;
    this.currentLine = null;
    this.stepQueue = [];
    this.stepCursor = 0;
    this.callerStack = [];

    if (this.pendingUiCommit) {
      const commit = this.pendingUiCommit;
      this.pendingUiCommit = null;
      commit();
    }

    try {
      HR_WASM_BACKEND.vs6DebugContinue();
      HR_HOST_SDK.sys.setProcessState(this.activeAppId, VS6_THEME_CONSTANTS.KERNEL_STATE_RUNNING);
    } catch (contErr) {
      console.warn('[HR_DEBUG_ENGINE] vs6DebugContinue warning:', contErr);
    }

    this.notifyListeners();
    return {
      finished: true,
      line: null,
      message: `Resumed ${fnName}() -> returned ${finalVal} (Process ${this.activeAppId} RUNNING)`,
    };
  }

  public stopDebugging(): void {
    this.state = VsDebugState.Design;
    this.currentLine = null;
    this.stepQueue = [];
    this.stepCursor = 0;
    this.pendingUiCommit = null;
    try {
      HR_WASM_BACKEND.vs6DebugContinue();
      HR_HOST_SDK.sys.setProcessState(this.activeAppId, VS6_THEME_CONSTANTS.KERNEL_STATE_RUNNING);
    } catch (stopErr) {
      console.warn('[HR_DEBUG_ENGINE] stopDebugging warning:', stopErr);
    }
    this.notifyListeners();
  }
}

export const HR_DEBUG_ENGINE = new HrDebuggerEngine();

if (typeof window !== 'undefined') {
  window.HR_DEBUG_ENGINE = HR_DEBUG_ENGINE;
}
exportCommonJsSymbols({
  HR_DEBUG_ENGINE,
  HrDebuggerEngine,
});

