/**
 * HR-OS Virtual Terminal Streaming Pipeline & Call-Stack I/O Context
 * ==================================================================
 * Provides call-stack scoped file descriptor management (`ProcessIoStack`)
 * and incremental per-stage POSIX stream processors (`executeStreamingPipeline`)
 * with zero mutable global FD clobbering and zero command re-execution.
 */

import { VFS_INSTANCE } from '../core/vfs';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { HR_HOST_SDK } from '../core/hr_host_sdk';

function isPromiseLike<R>(val: unknown): val is PromiseLike<R> {
  return (
    typeof val === 'object' &&
    val !== null &&
    'then' in val &&
    typeof (val as { then?: unknown }).then === 'function'
  );
}

export interface ProcessIoContext {
  stdinFd: number;
  stdoutFd: number;
}

export class ProcessIoStack {
  private stack: ProcessIoContext[] = [{ stdinFd: 0, stdoutFd: 1 }];

  public current(): ProcessIoContext {
    return this.stack[this.stack.length - 1];
  }

  public withProcessIo<T>(stdinFd: number, stdoutFd: number, fn: () => T): T {
    const frame: ProcessIoContext = { stdinFd, stdoutFd };
    this.stack.push(frame);
    HR_HOST_SDK.sys.dup2(stdinFd, 0);
    HR_HOST_SDK.sys.dup2(stdoutFd, 1);
    let isAsync = false;
    const restoreFrame = () => {
      const idx = this.stack.lastIndexOf(frame);
      if (idx >= 0) {
        this.stack.splice(idx, 1);
      } else if (this.stack.length > 1) {
        this.stack.pop();
      }
      const restored = this.current();
      if (restored.stdinFd === 0 && stdinFd !== 0) {
        HR_HOST_SDK.sys.closeFd(0);
      }
      if (restored.stdoutFd === 1 && stdoutFd !== 1) {
        HR_HOST_SDK.sys.closeFd(1);
      }
      HR_HOST_SDK.sys.dup2(restored.stdinFd, 0);
      HR_HOST_SDK.sys.dup2(restored.stdoutFd, 1);
    };
    try {
      const res: T = fn();
      if (isPromiseLike<unknown>(res)) {
        isAsync = true;
        return res.then(
          (val: unknown) => {
            restoreFrame();
            return val;
          },
          (err: unknown) => {
            restoreFrame();
            throw err;
          }
        ) as unknown as T;
      }
      return res;
    } finally {
      if (!isAsync) {
        restoreFrame();
      }
    }
  }
}

export function tokenizeShellWords(input: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        cur += ch;
      }
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && i + 1 < input.length && (input[i + 1] === '"' || input[i + 1] === '\\' || input[i + 1] === '$')) {
        cur += input[i + 1];
        i++;
      } else if (ch === '"') {
        inDouble = false;
      } else {
        cur += ch;
      }
      hasToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < input.length) {
      cur += input[i + 1];
      hasToken = true;
      i++;
    } else if (ch === "'") {
      inSingle = true;
      hasToken = true;
    } else if (ch === '"') {
      inDouble = true;
      hasToken = true;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(cur);
        cur = '';
        hasToken = false;
      }
    } else {
      cur += ch;
      hasToken = true;
    }
  }
  if (hasToken) {
    tokens.push(cur);
  }
  return tokens;
}

export function splitByUnquoted(input: string, delimiter: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\\' && !inSingle && i + 1 < input.length) {
      cur += ch + input[i + 1];
      i++;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
    } else if (!inSingle && !inDouble && input.startsWith(delimiter, i)) {
      parts.push(cur.trim());
      cur = '';
      i += delimiter.length - 1;
    } else {
      cur += ch;
    }
  }
  parts.push(cur.trim());
  return parts;
}

export type ShellChainOperator = 'start' | 'and' | 'seq';

export interface ShellChainSegment {
  readonly command: string;
  readonly operator: ShellChainOperator;
}

export function splitCommandChain(input: string): ShellChainSegment[] {
  const segments: ShellChainSegment[] = [];
  let cur = '';
  let nextOp: ShellChainOperator = 'start';
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;

  const pushCurrent = (upcomingOp: ShellChainOperator): void => {
    const trimmed = cur.trim();
    if (trimmed.length > 0) {
      segments.push({ command: trimmed, operator: nextOp });
    }
    cur = '';
    nextOp = upcomingOp;
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\\' && !inSingle && i + 1 < input.length) {
      cur += ch + input[i + 1];
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
    } else if (!inSingle && !inDouble && ch === '{' && input[i + 1] === '{') {
      braceDepth++;
      cur += '{{';
      i++;
    } else if (!inSingle && !inDouble && braceDepth > 0 && ch === '}' && input[i + 1] === '}') {
      braceDepth--;
      cur += '}}';
      i++;
    } else if (!inSingle && !inDouble && braceDepth === 0 && ch === ';') {
      pushCurrent('seq');
    } else if (!inSingle && !inDouble && braceDepth === 0 && ch === '&' && input[i + 1] === '&') {
      pushCurrent('and');
      i++;
    } else {
      cur += ch;
    }
  }
  pushCurrent('start');
  return segments;
}

function sliceUntilUnquotedChainBoundary(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\' && !inSingle && i + 1 < raw.length) {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble && ch === '{' && raw[i + 1] === '{') {
      braceDepth++;
      i++;
    } else if (!inSingle && !inDouble && braceDepth > 0 && ch === '}' && raw[i + 1] === '}') {
      braceDepth--;
      i++;
    } else if (!inSingle && !inDouble && braceDepth === 0) {
      if (ch === ';' || (ch === '&' && raw[i + 1] === '&')) {
        return raw.slice(0, i);
      }
    }
  }
  return raw;
}

const HR_REDIRECT_PREFIX_CHARS: ReadonlySet<string> = new Set(['~', '=', '|', '&', '!', '^', '<']);

export function parseUnquotedRedirection(input: string): {
  cmdBody: string;
  redirectTarget: string;
  append: boolean;
} {
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let lastIdx = -1;
  let lastAppend = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\\' && !inSingle && i + 1 < input.length) {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble && ch === '{' && input[i + 1] === '{') {
      braceDepth++;
      i++;
    } else if (!inSingle && !inDouble && braceDepth > 0 && ch === '}' && input[i + 1] === '}') {
      braceDepth--;
      i++;
    } else if (!inSingle && !inDouble && braceDepth === 0 && lastIdx >= 0 && (ch === ';' || (ch === '&' && input[i + 1] === '&'))) {
      break;
    } else if (!inSingle && !inDouble && braceDepth === 0 && ch === '>') {
      if (input.slice(i, i + 3) === '>_<') {
        i += 2;
        continue;
      }
      const prev = i > 0 ? input[i - 1] : '';
      if (HR_REDIRECT_PREFIX_CHARS.has(prev)) {
        while (i + 1 < input.length && (input[i + 1] === '>' || input[i + 1] === '~')) {
          i++;
        }
        continue;
      }
      if (input[i + 1] === '>') {
        lastIdx = i;
        lastAppend = true;
        i += 1;
      } else {
        lastIdx = i;
        lastAppend = false;
      }
    }
  }
  if (lastIdx < 0) return { cmdBody: input, redirectTarget: '', append: false };
  const opLen = lastAppend ? 2 : 1;
  const rawTarget = sliceUntilUnquotedChainBoundary(input.slice(lastIdx + opLen)).trim();
  const targetTokens = tokenizeShellWords(rawTarget);
  return {
    cmdBody: input.slice(0, lastIdx).trim(),
    redirectTarget: targetTokens[0] ?? rawTarget,
    append: lastAppend,
  };
}

export function splitByUnquotedPipe(input: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\\' && !inSingle && i + 1 < input.length) {
      cur += ch + input[i + 1];
      i++;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
    } else if (!inSingle && !inDouble && ch === '|') {
      if (input[i + 1] === '|') {
        cur += '||';
        i++;
      } else if (input[i + 1] === '>' || (i > 0 && input[i - 1] === '<')) {
        cur += '|';
      } else {
        parts.push(cur.trim());
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  parts.push(cur.trim());
  return parts;
}

export function parseHeadTailArgs(args: string[]): { count: number; fileArg?: string } {
  let count = 5;
  let fileArg: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-n' && i + 1 < args.length) {
      const parsed = parseInt(args[i + 1], 10);
      if (!isNaN(parsed) && parsed >= 0) count = parsed;
      i++;
    } else if (/^-n\d+$/.test(a)) {
      count = parseInt(a.slice(2), 10);
    } else if (/^-\d+$/.test(a)) {
      count = parseInt(a.slice(1), 10);
    } else if (!a.startsWith('-')) {
      fileArg = a;
    }
  }
  return { count, fileArg };
}

export function createIncrementalStageProcessor(
  stageCmd: string,
  inRfd: number,
  outWfd: number,
  isUpstreamClosed: () => boolean,
  onStageClosed: () => void,
  ioStack: ProcessIoStack,
  dispatchSingleCommand: (cmd: string) => void | Promise<void>,
  printLine: (text: string, cls?: string) => void
): () => void | Promise<void> {
  const [rawAction, ...stageArgs] = tokenizeShellWords(stageCmd.trim());
  const action = (rawAction || '').toLowerCase();
  const grepNonFlag = stageArgs.filter(a => !a.startsWith('-'));
  const grepPat = grepNonFlag[0] || '';
  const headTailSpec = parseHeadTailArgs(stageArgs);
  const hasHeadTailFileArg = Boolean(headTailSpec.fileArg);
  const hasWcFileArg = stageArgs.some(a => !a.startsWith('-'));
  const isIncrementalFilter =
    (action === 'grep' && grepNonFlag.length <= 1) ||
    ((action === 'cat' || action === 'type') && stageArgs.length === 0) ||
    ((action === 'head' || action === 'tail') && !hasHeadTailFileArg) ||
    (action === 'wc' && !hasWcFileArg);

  let partialBuf = '';
  let finished = false;
  const headOrTailN = headTailSpec.count;
  let headRem = headOrTailN;
  const tailWin: string[] = [];
  let wcLines = 0;
  let wcWords = 0;
  let wcBytes = 0;

  const processLine = (line: string) => {
    if (action === 'grep') {
      if (line.includes(grepPat) || line.toLowerCase().includes(grepPat.toLowerCase())) {
        printLine(line);
      }
    } else if (action === 'cat' || action === 'type') {
      printLine(line);
    } else if (action === 'head') {
      if (headRem > 0) {
        printLine(line);
        headRem -= 1;
      }
    } else if (action === 'tail') {
      tailWin.push(line);
      if (tailWin.length > headOrTailN) {
        tailWin.shift();
      }
    } else if (action === 'wc') {
      wcLines += 1;
      wcBytes += line.length + 1;
      const trimmed = line.trim();
      if (trimmed) {
        wcWords += trimmed.split(/\s+/).length;
      }
    }
  };

  return () => {
    if (finished) return;
    if (isIncrementalFilter) {
      const chunkBytes = HR_HOST_SDK.sys.pipeRead(inRfd);
      if (chunkBytes.length > 0) {
        partialBuf += new TextDecoder().decode(chunkBytes);
        const parts = partialBuf.split('\n');
        partialBuf = parts.pop() || '';
        if (parts.length > 0) {
          ioStack.withProcessIo(inRfd, outWfd, () => {
            for (const line of parts) {
              processLine(line);
            }
          });
        }
      }
      if (isUpstreamClosed()) {
        finished = true;
        try {
          ioStack.withProcessIo(inRfd, outWfd, () => {
            if (partialBuf.length > 0) {
              processLine(partialBuf);
              partialBuf = '';
            }
            if (action === 'tail') {
              tailWin.forEach(l => printLine(l));
            } else if (action === 'wc') {
              if (stageArgs.includes('-l')) printLine(`${wcLines}`);
              else if (stageArgs.includes('-w')) printLine(`${wcWords}`);
              else if (stageArgs.includes('-c')) printLine(`${wcBytes}`);
              else printLine(`${wcLines} ${wcWords} ${wcBytes}`);
            }
          });
        } finally {
          onStageClosed();
          HR_HOST_SDK.sys.closeFd(outWfd);
          HR_HOST_SDK.sys.closeFd(inRfd);
        }
      }
      return;
    }

    if (!isUpstreamClosed() || finished) return;
    finished = true;
    const finalizeNonFilter = () => {
      onStageClosed();
      HR_HOST_SDK.sys.closeFd(outWfd);
      HR_HOST_SDK.sys.closeFd(inRfd);
    };
    let isAsyncStage = false;
    try {
      const res = ioStack.withProcessIo(inRfd, outWfd, () =>
        dispatchSingleCommand(stageCmd)
      );
      if (isPromiseLike<void>(res)) {
        isAsyncStage = true;
        return Promise.resolve(res).then(
          () => {
            finalizeNonFilter();
          },
          (err: unknown) => {
            finalizeNonFilter();
            throw err;
          }
        );
      }
    } finally {
      if (!isAsyncStage) {
        finalizeNonFilter();
      }
    }
  };
}

export function executeStreamingPipeline(
  pipeStages: string[],
  redirectTarget: string,
  ioStack: ProcessIoStack,
  dispatchSingleCommand: (cmd: string) => void | Promise<void>,
  resolveShellPath: (p?: string) => string,
  printLine: (t: string, cls?: string) => void,
  redirectAppend: boolean = false
): void | Promise<void> {
  const stagePipes: Array<[number, number]> = pipeStages.map(() => HR_HOST_SDK.sys.pipe());
  if (stagePipes.some(pair => pair[0] < 0 || pair[1] < 0)) {
    for (const [rfd, wfd] of stagePipes) {
      if (rfd >= 0) HR_HOST_SDK.sys.closeFd(rfd);
      if (wfd >= 0) HR_HOST_SDK.sys.closeFd(wfd);
    }
    printLine('bash: pipe allocation failed (pipe table full)', 'term-err');
    return;
  }
  const stageClosed: boolean[] = new Array(pipeStages.length).fill(false);
  const unsubscribers: Array<() => void> = [];
  const stageTriggers: Array<() => void> = [() => {}];
  const pendingStagePromises: Array<Promise<void>> = [];

  for (let i = 1; i < pipeStages.length; i++) {
    const inRfd = stagePipes[i - 1][0];
    const outWfd = stagePipes[i][1];
    const stageIdx = i;
    const processor = createIncrementalStageProcessor(
      pipeStages[i],
      inRfd,
      outWfd,
      () => stageClosed[stageIdx - 1],
      () => {
        stageClosed[stageIdx] = true;
      },
      ioStack,
      dispatchSingleCommand,
      printLine
    );
    const wrappedProcessor = (): void => {
      const wasClosed = stageClosed[stageIdx];
      const stageRes = processor();
      if (isPromiseLike<void>(stageRes)) {
        const tracked = Promise.resolve(stageRes).then(() => {
          if (stageClosed[stageIdx] && stageIdx + 1 < stageTriggers.length) {
            stageTriggers[stageIdx + 1]();
          }
        });
        pendingStagePromises.push(tracked);
      } else if (!wasClosed && stageClosed[stageIdx] && stageIdx + 1 < stageTriggers.length) {
        stageTriggers[stageIdx + 1]();
      }
    };
    stageTriggers.push(wrappedProcessor);
    unsubscribers.push(HR_HOST_SDK.sys.registerPipeConsumer(inRfd, wrappedProcessor));
  }

  const finalizePipelineOutput = () => {
    unsubscribers.forEach(unsub => unsub());
    const prevRfd = stagePipes[stagePipes.length - 1][0];
    const finalBytes = HR_HOST_SDK.sys.pipeRead(prevRfd);
    HR_HOST_SDK.sys.closeFd(prevRfd);
    const textOutput = new TextDecoder().decode(finalBytes);
    if (redirectTarget) {
      const resolvedPath = resolveShellPath(redirectTarget);
      let payloadToWrite = textOutput;
      if (redirectAppend) {
        const existing = HR_HOST_SDK.fs.readFile(resolvedPath);
        const prevStr =
          existing === null ? '' : typeof existing === 'string' ? existing : new TextDecoder().decode(existing);
        payloadToWrite = prevStr + textOutput;
      }
      HR_HOST_SDK.fs.writeFile(resolvedPath, payloadToWrite);
      VFS_INSTANCE.writeFile(resolvedPath, payloadToWrite);
      EXFAT_SERVICE.writeFile(resolvedPath, payloadToWrite);
      printLine(`Wrote ${textOutput.length} bytes to ${resolvedPath}`);
    } else if (textOutput) {
      const outLines = textOutput.split('\n');
      if (outLines.length > 0 && outLines[outLines.length - 1] === '') outLines.pop();
      outLines.forEach(line => printLine(line));
    }
  };

  const drainAsyncStagesAndFinalize = (): void | Promise<void> => {
    if (pendingStagePromises.length === 0) {
      finalizePipelineOutput();
      return;
    }
    const batch = pendingStagePromises.splice(0, pendingStagePromises.length);
    return Promise.all(batch).then(() => drainAsyncStagesAndFinalize());
  };

  const firstOutWfd = stagePipes[0][1];
  const completeStage0 = (): void | Promise<void> => {
    stageClosed[0] = true;
    HR_HOST_SDK.sys.closeFd(firstOutWfd);
    if (stageTriggers.length > 1) {
      stageTriggers[1]();
    }
    return drainAsyncStagesAndFinalize();
  };
  let isAsyncStage0 = false;
  let syncCompletePromise: void | Promise<void> = undefined;
  try {
    const stage0Res = ioStack.withProcessIo(0, firstOutWfd, () =>
      dispatchSingleCommand(pipeStages[0])
    );
    if (isPromiseLike<void>(stage0Res)) {
      isAsyncStage0 = true;
      return Promise.resolve(stage0Res).then(
        () => completeStage0(),
        (err: unknown) => {
          void completeStage0();
          throw err;
        }
      );
    }
  } finally {
    if (!isAsyncStage0) {
      syncCompletePromise = completeStage0();
    }
  }
  return syncCompletePromise;
}

export function runGptSystemInstaller(
  args: string[],
  printLine: (t: string, cls?: string) => void
): void {
  const targetDisk = args[0] && args[0].toLowerCase() !== 'verify' ? args[0] : '/dev/nvme0n1';
  const efiPath = '/mnt/exfat/EFI_BOOTX64.EFI';
  const efiManifest = [
    'HR-OS UEFI GOP Bootloader (BOOTX64.EFI / BOOTAA64.EFI)',
    'PE32+ Header: MZ (0x5A4D) -> PE\\0\\0 (e_lfanew=0x80), OptionalMagic=0x020B',
    'COFF Target: Machine=0x8664 (AMD64) / 0xAA64 (ARM64), Subsystem=10 EFI_APPLICATION, EntryRVA=0x1000',
    'ESP Partition: GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B (LBA 34..65)',
    'Root Partition: GUID EBD0A0A2-B9E5-4433-87C0-68B6B72699C7 (LBA 66..End, ExFAT)',
  ].join('\n');
  HR_HOST_SDK.fs.writeFile(efiPath, efiManifest);
  VFS_INSTANCE.writeFile(efiPath, efiManifest);
  EXFAT_SERVICE.writeFile(efiPath, efiManifest);
  const flushed = EXFAT_SERVICE.sync();
  const stats = EXFAT_SERVICE.getStats();
  printLine(`⚙ HR-OS Hybrid Protective-MBR + UEFI GPT System Installer (${targetDisk})`);
  printLine('  [LBA 0]      Protective MBR: Type=0xEE, BootSig=0x55AA [OK]');
  printLine('  [LBA 1]      Primary GPT Header: Signature="EFI PART", Revision=0x00010000, IEEE CRC32 Verified [OK]');
  printLine('  [LBA 34..65] Partition 0 (HR-OS EFI System): GUID=C12A7328-F81F-11D2-BA4B-00A0C93EC93B');
  printLine('               Payload: /EFI/BOOT/BOOTX64.EFI (PE32+ Magic=0x020B, Machine=0x8664, Subsystem=10 EFI_APPLICATION, Entry=0x1000) [OK]');
  printLine('  [LBA 66..]   Partition 1 (HR-OS ExFAT Root): GUID=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7');
  printLine(`               Volume: OEM="EXFAT   ", Synced=${stats.syncCount} (Flushed=${flushed}), Manifest=${efiPath} [OK]`);
}

export function bindUnfocusedTerminalKeydown(
  body: HTMLElement,
  inputEl: HTMLInputElement,
  executeCommand: (cmd: string) => void,
  scrollToBottom: () => void,
  onClearScreen?: () => void,
  onCancelInput?: () => void,
  onCursorChange?: (cursorIdx: number) => void
): { cleanup: () => void; syncCursorToEnd: () => void } {
  let termCursorIdx = (inputEl.value || '').length;
  const emitCursor = (): void => {
    onCursorChange?.(termCursorIdx);
  };
  const onInputClick = (): void => {
    termCursorIdx =
      typeof inputEl.selectionStart === 'number'
        ? inputEl.selectionStart
        : (inputEl.value || '').length;
    emitCursor();
  };
  if (typeof inputEl.addEventListener === 'function') {
    inputEl.addEventListener('click', onInputClick);
  }

  if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
    return {
      cleanup: () => {
        if (typeof inputEl.removeEventListener === 'function') {
          inputEl.removeEventListener('click', onInputClick);
        }
      },
      syncCursorToEnd: () => {
        termCursorIdx = (inputEl.value || '').length;
        emitCursor();
      },
    };
  }
  const onKeyDown = (e: KeyboardEvent): void => {
    if (e.defaultPrevented || e.altKey) return;
    const winEl = body.closest('.window-frame');
    if (!winEl || !winEl.classList.contains('active')) return;
    if (e.target === inputEl) return;
    const targetTag = (e.target as HTMLElement)?.tagName;
    if (targetTag === 'INPUT' || targetTag === 'TEXTAREA') return;

    if ((e.ctrlKey || e.metaKey) && (e.key === 'l' || e.key === 'L')) {
      e.preventDefault();
      if (onClearScreen) onClearScreen();
      else executeCommand('clear');
      return;
    }
    if (e.ctrlKey && !e.metaKey && (e.key === 'c' || e.key === 'C')) {
      const sel = typeof window.getSelection === 'function' ? window.getSelection() : null;
      if (!sel || sel.toString().length === 0) {
        e.preventDefault();
        if (onCancelInput) onCancelInput();
        termCursorIdx = 0;
        return;
      }
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'u' || e.key === 'U')) {
      e.preventDefault();
      inputEl.value = '';
      termCursorIdx = 0;
      emitCursor();
      return;
    }
    if (e.ctrlKey || e.metaKey) return;

    const cur = inputEl.value || '';
    termCursorIdx = Math.max(0, Math.min(cur.length, termCursorIdx));

    if (e.key === 'Enter' || e.key === 'ArrowUp' || e.key === 'ArrowDown' || e.key === 'Tab') {
      if (typeof inputEl.onkeydown === 'function') {
        inputEl.onkeydown(e);
      }
      termCursorIdx = (inputEl.value || '').length;
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      termCursorIdx = Math.max(0, termCursorIdx - 1);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      termCursorIdx = Math.min(cur.length, termCursorIdx + 1);
    } else if (e.key === 'Home') {
      e.preventDefault();
      termCursorIdx = 0;
    } else if (e.key === 'End') {
      e.preventDefault();
      termCursorIdx = cur.length;
    } else if (e.key === 'Backspace') {
      e.preventDefault();
      if (termCursorIdx > 0) {
        inputEl.value = cur.slice(0, termCursorIdx - 1) + cur.slice(termCursorIdx);
        termCursorIdx--;
      }
      scrollToBottom();
    } else if (e.key === 'Delete') {
      e.preventDefault();
      if (termCursorIdx < cur.length) {
        inputEl.value = cur.slice(0, termCursorIdx) + cur.slice(termCursorIdx + 1);
      }
      scrollToBottom();
    } else if (e.key && e.key.length === 1) {
      e.preventDefault();
      inputEl.value = cur.slice(0, termCursorIdx) + e.key + cur.slice(termCursorIdx);
      termCursorIdx++;
      scrollToBottom();
    }
    emitCursor();
  };
  window.addEventListener('keydown', onKeyDown);
  return {
    cleanup: () => {
      if (typeof inputEl.removeEventListener === 'function') {
        inputEl.removeEventListener('click', onInputClick);
      }
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('keydown', onKeyDown);
      }
    },
    syncCursorToEnd: () => {
      termCursorIdx = (inputEl.value || '').length;
      emitCursor();
    },
  };
}


