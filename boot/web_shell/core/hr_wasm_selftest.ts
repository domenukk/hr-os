/**
 * HR-OS In-Browser Automated OS, UI Layer, HR-Code 6.0, Debugger, USB BOT & WASM Compiler Self-Tests
 * ==================================================================================================
 * Extracted from hr_wasm_backend.ts to keep core modules modular and well under 900 lines.
 */

import { formatUnknownError } from './types';
import type { WasmCompiledHrModule } from './hr_wasm_backend';

export interface BrowserTestCaseResult {
  id: string;
  suite: string;
  name: string;
  passed: boolean;
  durationMs: number;
  details: string;
}

export interface BrowserTestSuiteSummary {
  total: number;
  passed: number;
  failed: number;
  durationMs: number;
  rustWasmCompilerActive: boolean;
  vs6KernelWasmActive: boolean;
  usbKernelWasmActive: boolean;
  results: BrowserTestCaseResult[];
}

export interface Vs6KernelDebugSnapshot {
  debugState: number;
  pausedLine: number;
  localNextVal: number;
}

export interface HrWasmSelfTestHost {
  ensureRustCompilerLoaded(): Promise<boolean>;
  isRustCompilerLoaded(): boolean;
  isVs6KernelWasmLoaded(): boolean;
  isUsbKernelWasmLoaded(): boolean;
  compileAndInstantiate(
    source: string,
    onUiSetText?: (domId: string, val: number) => void,
    onNotify?: (msg: string) => void
  ): WasmCompiledHrModule;
  evaluateReplExpression(
    expr: string,
    contextSource: string,
    locals: Array<{ name: string; value: string; hrType?: string }>
  ): { value: string; isError: boolean };
  vs6Reset(pid: number): number;
  vs6ToggleBreakpoint(line: number): boolean;
  vs6HasBreakpoint(line: number): boolean;
  vs6DispatchFormEvent(handlerLine: number, delta: number): number;
  vs6ReadState(): Vs6KernelDebugSnapshot;
  vs6DebugStep(): number;
  vs6DebugContinue(): number;
  usbWriteSector(
    lba: number,
    payload: Uint8Array
  ): {
    status: number;
    cbwSignature: number;
    cswSignature: number;
    cbwTag: number;
    sectorsWritten: number;
  };
  usbReadSector(lba: number): {
    status: number;
    data: Uint8Array;
    cbwSignature: number;
    cswSignature: number;
    sectorsRead: number;
  };
}

export async function runAllBrowserSelfTests(
  host: HrWasmSelfTestHost
): Promise<BrowserTestSuiteSummary> {
  const suiteStart = performance.now();
  await host.ensureRustCompilerLoaded();
  const results: BrowserTestCaseResult[] = [];

  const runCase = (suite: string, id: string, name: string, fn: () => string): void => {
    const t0 = performance.now();
    try {
      const details = fn();
      results.push({
        id,
        suite,
        name,
        passed: true,
        durationMs: Number((performance.now() - t0).toFixed(2)),
        details,
      });
    } catch (err: unknown) {
      results.push({
        id,
        suite,
        name,
        passed: false,
        durationMs: Number((performance.now() - t0).toFixed(2)),
        details: formatUnknownError(err),
      });
    }
  };

  runCase(
    'WASM Compiler',
    'wasm-comp-01',
    'Compile HR-Lang functions & constants to WebAssembly (.wasm) binary',
    () => {
      const src = `
        og d-_-b BASE_STEP ~> 5 >_<
        cook add_step |d-_-b cur| ~> d-_-b {uwu}
          fr d-_-b next_val ~> cur +_+ BASE_STEP >_<
          state_count ~> next_val >_<
          cooked next_val >_<
        {owo}
      `;
      const compiled = host.compileAndInstantiate(src);
      if (!compiled.report.success || compiled.wasmBinary.length < 32) {
        throw new Error('Failed to compile HR-Lang to WASM');
      }
      if (
        compiled.wasmBinary[0] !== 0x00 ||
        compiled.wasmBinary[1] !== 0x61 ||
        compiled.wasmBinary[2] !== 0x73 ||
        compiled.wasmBinary[3] !== 0x6d
      ) {
        throw new Error('Invalid WASM magic header');
      }
      return `Emitted ${compiled.wasmBinary.length}B .wasm (${compiled.report.functions.join(', ')})`;
    }
  );

  runCase(
    'WASM Compiler',
    'wasm-comp-02',
    'Execute compiled Form1.hr Code-Behind handlers in WebAssembly.Instance',
    () => {
      let lastDomId = '';
      let lastDomVal = -999;
      const src = `
        cook CommandInc_Click |d-_-b sender| ~> d-_-b {uwu}
          jk next_val ~> state_count +_+ 1 >_<
          state_count ~> next_val >_<
          ui_set_text {{count-val}} / state_count // >_<
          cooked state_count >_<
        {owo}
        cook CommandDec_Click |d-_-b sender| ~> d-_-b {uwu}
          jk next_val ~> state_count -_- 1 >_<
          state_count ~> next_val >_<
          ui_set_text {{count-val}} / state_count // >_<
          cooked state_count >_<
        {owo}
        cook CommandReset_Click |d-_-b sender| ~> d-_-b {uwu}
          state_count ~> 0 >_<
          ui_set_text {{count-val}} / 0 // >_<
          cooked 0 >_<
        {owo}
      `;
      const mod = host.compileAndInstantiate(src, (id, val) => {
        lastDomId = id;
        lastDomVal = val;
      });
      const r1 = mod.invokeHandler('CommandInc_Click', 1);
      const r2 = mod.invokeHandler('CommandInc_Click', 1);
      const r3 = mod.invokeHandler('CommandDec_Click', 1);
      const r4 = mod.invokeHandler('CommandReset_Click', 1);
      if (r1 !== 1 || r2 !== 2 || r3 !== 1 || r4 !== 0) {
        throw new Error(`Unexpected sequence: ${r1}, ${r2}, ${r3}, ${r4}`);
      }
      if (lastDomId !== 'count-val' || lastDomVal !== 0) {
        throw new Error(`Host import ui_set_text mismatch: ${lastDomId}=${lastDomVal}`);
      }
      return 'CommandInc_Click -> 1 -> 2, CommandDec_Click -> 1, CommandReset_Click -> 0 (ui_set_text verified)';
    }
  );

  if (host.isRustCompilerLoaded()) {
    runCase(
      'WASM Compiler',
      'wasm-comp-03',
      'Rust-in-WASM Parser, TypeChecker & ConsentChecker reject invalid syntax, types & use-after-move',
      () => {
        const badSyntax = host.compileAndInstantiate('cook broken_fn |d-_-b x {uwu} cooked x');
        if (badSyntax.report.success) {
          throw new Error('Expected syntax error on unclosed parameter list');
        }
        const badType = host.compileAndInstantiate(
          'cook bad_ty || ~> d-_-b {uwu}\n  fr d-_-b n ~> {{wrong}} >_<\n  cooked n >_<\n{owo}'
        );
        if (badType.report.success || badType.report.stage !== 'types') {
          throw new Error(`Expected types stage failure, got ${JSON.stringify(badType.report)}`);
        }
        const badConsent = host.compileAndInstantiate(
          'cook bad_mv || ~> $_$ {uwu}\n  fr $_$ a ~> {{tok}} >_<\n  fr $_$ b ~> a >_<\n  ngl a >_<\n  cooked b >_<\n{owo}'
        );
        if (badConsent.report.success) {
          throw new Error('Expected consent/borrow rejection on use-after-move');
        }
        const replRes = host.evaluateReplExpression('20 +_+ 22', '', []);
        if (replRes.isError || !replRes.value.startsWith('42')) {
          throw new Error(`Expected REPL 42, got ${JSON.stringify(replRes)}`);
        }
        return `Parser + TypeChecker (Ln ${badType.report.diagnostics[0]?.line}) + ConsentChecker + REPL (${replRes.value}) verified`;
      }
    );
  }

  runCase(
    'WASM Compiler',
    'wasm-comp-04',
    'Live Form1.hr Code-Behind edit (+_+ 10 custom step) dynamically compiles to .wasm & executes',
    () => {
      const customSrc = `
        cook CommandInc_Click |d-_-b sender| ~> d-_-b {uwu}
          jk next_val ~> state_count +_+ 10 >_<
          state_count ~> next_val >_<
          ui_set_text {{count-val}} / state_count // >_<
          cooked state_count >_<
        {owo}
      `;
      const mod = host.compileAndInstantiate(customSrc);
      mod.setGlobalStateCount(5);
      const out1 = mod.invokeHandler('CommandInc_Click', 1);
      const out2 = mod.invokeHandler('CommandInc_Click', 1);
      if (out1 !== 15 || out2 !== 25) {
        throw new Error(`Expected custom +10 step (5 -> 15 -> 25), got ${out1}, ${out2}`);
      }
      return `Custom Form1.hr (+_+ 10) compiled to ${mod.wasmBinary.length}B .wasm -> 5 -> ${out1} -> ${out2}`;
    }
  );

  runCase(
    'Kernel Services (WASM)',
    'wasm-kern-01',
    'vs6_backend.hr in WASM: Breakpoint table, TRACED pause, Step Over & Continue',
    () => {
      if (!host.isVs6KernelWasmLoaded()) throw new Error('vs6_backend.wasm not loaded');
      host.vs6Reset(77);
      const added = host.vs6ToggleBreakpoint(240);
      const has = host.vs6HasBreakpoint(240);
      const pausedRet = host.vs6DispatchFormEvent(240, 1);
      const stPaused = host.vs6ReadState();
      const step0 = host.vs6DebugStep();
      const stStep0 = host.vs6ReadState();
      const step1 = host.vs6DebugStep();
      const cont = host.vs6DebugContinue();
      const stFinal = host.vs6ReadState();
      host.vs6ToggleBreakpoint(240);
      if (
        !added ||
        !has ||
        stPaused.debugState !== 5 ||
        stStep0.localNextVal !== 1 ||
        cont !== 1 ||
        stFinal.debugState !== 1
      ) {
        throw new Error(
          `VS6 WASM state mismatch: ${JSON.stringify({ pausedRet, stPaused, step0, stStep0, step1, cont, stFinal })}`
        );
      }
      return `Paused @ Ln ${stPaused.pausedLine} (state=5) -> Step0 (next_val=${stStep0.localNextVal}) -> Continue (state_count=${cont}, state=1)`;
    }
  );

  runCase(
    'Kernel Services (WASM)',
    'wasm-kern-02',
    'usb_msd_drv.hr in WASM: USB 2.0 Bulk-Only Transport (CBW 0x43425355 / CSW 0x53425355) sector I/O',
    () => {
      if (!host.isUsbKernelWasmLoaded()) throw new Error('usb_msd_drv.wasm not loaded');
      const payload = new TextEncoder().encode('HR-OS WASM USB STICK SECTOR VERIFICATION PAYLOAD');
      const wr = host.usbWriteSector(5, payload);
      const rd = host.usbReadSector(5);
      const decoded = new TextDecoder().decode(rd.data.subarray(0, payload.length));
      if (
        wr.cbwSignature !== 0x43425355 ||
        wr.cswSignature !== 0x53425355 ||
        decoded !== 'HR-OS WASM USB STICK SECTOR VERIFICATION PAYLOAD'
      ) {
        throw new Error(
          `USB BOT mismatch: CBW=0x${wr.cbwSignature.toString(16)} CSW=0x${wr.cswSignature.toString(16)} text=${decoded}`
        );
      }
      return `BOT CBW=0x${wr.cbwSignature.toString(16)} ("USBC") CSW=0x${wr.cswSignature.toString(16)} ("USBS") Tag=#${wr.cbwTag} Sector LBA=5 verified`;
    }
  );

  const dbg = typeof window !== 'undefined' ? window.HR_DEBUG_ENGINE : undefined;
  if (dbg) {
    runCase(
      'HR-Code 6.0 & OS UI',
      'ui-vs6-01',
      'Forms Designer auto-forwards button events & syncs Toolbox controls into Form1.hr',
      () => {
        let committedVal = -1;
        dbg.interceptOrExecuteEvent(
          'app-hr_counter',
          'CommandInc_Click',
          'btn-inc',
          10,
          1,
          'cook CommandInc_Click |$_$ sender| ~> d-_-b {uwu}\n  jk next_val ~> state_count +_+ 1 >_<\n  state_count ~> next_val >_<\n  cooked state_count >_<\n{owo}',
          (val: number) => {
            committedVal = val;
          }
        );
        if (committedVal !== 11) {
          throw new Error(`Expected auto-forward commit 11, got ${committedVal}`);
        }
        return `Form1.btn-inc -> Form1.hr!CommandInc_Click committed ${committedVal}`;
      }
    );

    runCase(
      'HR-Code 6.0 & OS UI',
      'ui-vs6-02',
      'In-OS Step Debugger pauses at breakpoint (TRACED BKPT), updates Locals & Watch, and resumes',
      () => {
        dbg.setBreakpoint(2, true);
        let resumedVal = -1;
        const paused = dbg.interceptOrExecuteEvent(
          'app-hr_counter',
          'CommandInc_Click',
          'btn-inc',
          0,
          1,
          'cook CommandInc_Click |$_$ sender| ~> d-_-b {uwu}\n  jk next_val ~> state_count +_+ 1 >_<\n  state_count ~> next_val >_<\n  cooked state_count >_<\n{owo}',
          (val: number) => {
            resumedVal = val;
          }
        );
        dbg.stepNext();
        const localsAfterStep = dbg.getLocals();
        const nextValEntry = localsAfterStep.find(
          (v: { name: string; value: string }) => v.name === 'next_val'
        );
        const contRes = dbg.continueExecution();
        dbg.setBreakpoint(2, false);
        if (!paused || nextValEntry?.value !== '1' || resumedVal !== 1 || !contRes.finished) {
          throw new Error(
            `Debugger step mismatch: paused=${paused} next_val=${nextValEntry?.value} resumed=${resumedVal}`
          );
        }
        return `Breakpoint paused @ Ln 2 -> Step Over (next_val=${nextValEntry.value}) -> Continue (returned ${resumedVal})`;
      }
    );
  }

  const passed = results.filter(r => r.passed).length;
  return {
    total: results.length,
    passed,
    failed: results.length - passed,
    durationMs: Number((performance.now() - suiteStart).toFixed(2)),
    rustWasmCompilerActive: host.isRustCompilerLoaded(),
    vs6KernelWasmActive: host.isVs6KernelWasmLoaded(),
    usbKernelWasmActive: host.isUsbKernelWasmLoaded(),
    results,
  };
}
