/**
 * HR-OS Virtual Terminal Application
 * ==================================
 * Interactive POSIX-compatible Ring 3 command shell with pipe-aware `ls`,
 * streaming FD pipelines, focus-on-click, and `Ctrl+L` / `Ctrl+C` terminal control.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  ShellEvent,
  StartMenuSlot,
  VfsNode,
  WINDOW_CLOSE_HOOKS,
  WindowManagerInterface,
} from '../core/types';
import { applySolidSurface, isStandardRgbBrowser, solidifyDomSurfaces } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { VFS_INSTANCE } from '../core/vfs';
import { HrCompiler, HrAppInstaller } from '../core/hr_sdk';
import { openFileInEditor } from './editor';
import { HR_HOST_SDK } from '../core/hr_host_sdk';
import {
  KERNEL_EXFAT_SYNCED,
  deleteKernelExfatAsync,
  hydrateExfatDirectoryFromKernel,
  mkdirKernelExfatAsync,
  readKernelExfatTextAsync,
  renameKernelExfatAsync,
  writeKernelExfatFileAsync,
} from '../core/hr_app_lifecycle';
import { executeWasiModuleHeadless, resolveWasmModuleForExecution } from './wasm_runner';
import {
  ProcessIoStack,
  bindUnfocusedTerminalKeydown,
  executeStreamingPipeline,
  parseHeadTailArgs,
  parseUnquotedRedirection,
  runGptSystemInstaller,
  splitCommandChain,
  splitByUnquotedPipe,
  tokenizeShellWords,
} from './terminal_pipes';
import { dispatchBuiltinDiagnosticCommand } from './terminal_commands';

const KNOWN_SHELL_COMMANDS: readonly string[] = [
  'help', 'ls', 'dir', 'tree', 'cat', 'type', 'touch', 'mkdir', 'rmdir', 'rm', 'del',
  'mv', 'ren', 'drivers', 'kernel', 'kshell', 'dom', 'doom',
  'write', 'edit', 'cd', 'pwd', 'hr', 'bench', 'top', 'ps', 'kill', 'netstat',
  'ifconfig', 'ping', 'apps', 'launch', 'sysinfo', 'neofetch', 'exfat', 'uname',
  'whoami', 'date', 'echo', 'clear', 'exit', 'weather', 'calc', 'calculator',
  'browser', 'explorer', 'files', 'wasm', 'taskmgr', 'hello', 'mount', 'usb',
  'curl', 'compile', 'install', 'gpt', 'wasi', 'uptime', 'free', 'mem', 'grep',
  'wc', 'head', 'tail', 'theme',
];

const TERMINAL_STARTUP_BANNER_HTML =
  `<div class="term-line banner" style="color:#ffffff;">HR-OS [Version 0.1.0]</div>` +
  `<div class="term-line" style="color:#888888;margin-bottom:6px;">Type 'help' for commands.</div>`;

const TERMINAL_RUN_HOOKS = new WeakMap<HTMLElement, (cmd: string) => void>();

export function runCommandInTerminal(wm: WindowManagerInterface, cmd: string): void {
  TerminalApp.launch(wm);
  const win = wm.getWindow(AppId.Terminal);
  const body = win?.element?.querySelector('.window-body') as HTMLElement | null;
  const hook = body ? TERMINAL_RUN_HOOKS.get(body) : undefined;
  if (hook) {
    hook(cmd);
  }
}

export function renderTerminalHtml(): string {
  return `
    <style>@keyframes hrosTermBlink{0%,49%{opacity:1;}50%,100%{opacity:0;}}.window-frame.active .term-cursor.term-cursor-blink{animation:hrosTermBlink 1.06s step-end infinite;}.window-frame.inactive .term-cursor{background-color:transparent;color:#cccccc;outline:1px solid #94a3b8;}</style>
    <div class="terminal-container" style="height:100%;display:flex;flex-direction:column;overflow-y:auto;background:#000000;background-color:#000000;isolation:isolate;border:1px solid #000000;border-radius: 0;box-shadow: none;box-sizing:border-box;color:#ffffff;font-family:DejaVu Sans Mono,monospace;padding:6px 8px;cursor:text;">
      <div class="terminal-output" style="flex:0 0 auto;line-height:1.35;font-size:12px;color:#cccccc;font-variant-numeric:tabular-nums;">
        ${TERMINAL_STARTUP_BANNER_HTML}
      </div>
      <div class="terminal-input-row" style="display:flex;align-items:center;gap:4px;margin-top:2px;border:none;padding-top:2px;flex:0 0 auto;">
        <span class="term-prompt" style="color:#ffffff;font-weight:normal;font-size:12px;white-space:nowrap;">C:\\Documents and Settings\\CosmoPilot&gt;</span>
        <span class="term-input-wrap" style="position:relative;flex:1;min-width:32px;min-height:16px;display:inline-flex;align-items:center;cursor:text;">
          <span class="term-input-mirror" aria-hidden="true" style="pointer-events:none;white-space:pre;font-family:DejaVu Sans Mono,monospace;font-size:12px;line-height:15px;color:#ffffff;"><span class="term-before"></span><span class="term-cursor" style="display:inline-block;width:7.2px;height:13px;line-height:13px;background-color:#ffffff;color:#000000;vertical-align:text-bottom;text-align:center;">&nbsp;</span><span class="term-after"></span></span>
          <input type="text" class="term-input" spellcheck="false" style="position:absolute;left:0;top:0;width:100%;height:100%;background:transparent;border:none;outline:none;color:transparent;caret-color:transparent;font-family:DejaVu Sans Mono,monospace;font-size:12px;cursor:text;" />
        </span>
      </div>
    </div>
  `;
}

export function bindTerminalControls(body: HTMLElement, wmArg?: WindowManagerInterface): void {
  const containerEl = body.querySelector('.terminal-container') as HTMLElement | null;
  const outputEl = body.querySelector('.terminal-output') as HTMLElement | null;
  const inputEl = body.querySelector('.term-input') as HTMLInputElement | null;
  const promptEl = body.querySelector('.term-prompt') as HTMLElement | null;
  const beforeEl = body.querySelector('.term-before') as HTMLElement | null;
  const cursorEl = body.querySelector('.term-cursor') as HTMLElement | null;
  const afterEl = body.querySelector('.term-after') as HTMLElement | null;
  if (!outputEl || !inputEl) return;
  if (BOUND_DOM_ELEMENTS.has(body)) return;
  BOUND_DOM_ELEMENTS.add(body);
  const wm: WindowManagerInterface | undefined =
    wmArg || (typeof window !== 'undefined' ? window.__hros_wm : undefined);

  let blinkResumeTimer: ReturnType<typeof setTimeout> | null = null;
  const renderTermCursor = (explicitIdx?: number): void => {
    if (!beforeEl || !cursorEl || !afterEl) return;
    const val = inputEl.value || '';
    const rawIdx =
      typeof explicitIdx === 'number'
        ? explicitIdx
        : typeof inputEl.selectionStart === 'number'
          ? inputEl.selectionStart
          : val.length;
    const idx = Math.max(0, Math.min(val.length, rawIdx));
    beforeEl.textContent = val.slice(0, idx);
    if (idx < val.length) {
      cursorEl.textContent = val[idx];
      afterEl.textContent = val.slice(idx + 1);
    } else {
      cursorEl.textContent = '\u00a0';
      afterEl.textContent = '';
    }
    if (cursorEl.classList) cursorEl.classList.remove('term-cursor-blink');
    if (blinkResumeTimer !== null) {
      clearTimeout(blinkResumeTimer);
      blinkResumeTimer = null;
    }
    if (
      typeof isStandardRgbBrowser === 'function' &&
      isStandardRgbBrowser() &&
      typeof window !== 'undefined' &&
      typeof window.setTimeout === 'function'
    ) {
      blinkResumeTimer = setTimeout(() => {
        if (cursorEl.classList) cursorEl.classList.add('term-cursor-blink');
      }, 900);
    }
  };
  renderTermCursor(0);

  let scrollRafPending = false;
  const flushScrollToBottom = (): void => {
    scrollRafPending = false;
    outputEl.scrollTop = outputEl.scrollHeight;
    if (containerEl) containerEl.scrollTop = containerEl.scrollHeight;
    if (outputEl.parentElement) outputEl.parentElement.scrollTop = outputEl.parentElement.scrollHeight;
  };
  const scrollToBottom = (): void => {
    if (typeof requestAnimationFrame === 'function') {
      if (scrollRafPending) return;
      scrollRafPending = true;
      requestAnimationFrame(flushScrollToBottom);
    } else {
      flushScrollToBottom();
    }
  };

  let cwd = '/home';

  const getPromptText = (): string => {
    if (cwd === '/home' || cwd.startsWith('/home/')) {
      const sub = cwd.slice('/home'.length).replace(/\//g, '\\');
      return `C:\\Documents and Settings\\CosmoPilot${sub}>`;
    }
    if (cwd.startsWith('/mnt/exfat')) {
      const sub = cwd.slice('/mnt/exfat'.length).replace(/\//g, '\\');
      return `C:${sub || '\\'}>`;
    }
    if (cwd === '/') return 'C:\\>';
    return `C:${cwd.replace(/\//g, '\\')}>`;
  };

  const updatePrompt = (): void => {
    if (promptEl) promptEl.textContent = getPromptText();
  };

  const resolveShellPath = (rawPath?: string): string => {
    let p = (rawPath || '').trim();
    if (!p || p === '.') return cwd;
    if (p === '~') return '/home';
    if (p.startsWith('~/')) p = '/home/' + p.slice(2);
    if (p.startsWith('C:\\') || p.startsWith('c:\\') || p.startsWith('C:/') || p.startsWith('c:/')) {
      const sub = p.slice(3).replace(/\\/g, '/');
      const homePrefix = sub.match(/^documents and settings\/(?:user|cosmopilot)/i);
      p = homePrefix ? '/home' + sub.slice(homePrefix[0].length) : '/mnt/exfat/' + sub;
    } else if (!p.startsWith('/')) {
      p = (cwd === '/' ? '' : cwd) + '/' + p;
    }
    const parts = p.split('/').filter(x => x.length > 0 && x !== '.');
    const resolvedParts: string[] = [];
    for (const part of parts) {
      if (part === '..') {
        if (resolvedParts.length > 0) resolvedParts.pop();
      } else {
        resolvedParts.push(part);
      }
    }
    return '/' + resolvedParts.join('/');
  };

  const cmdHistory: string[] = [];
  let historyIdx = -1;
  let lastSegmentHadError = false;
  const ioStack = new ProcessIoStack();
  const stripHtml = (html: string): string => html.replace(/<[^>]*>/g, '');

  const printLine = (text: string, cls = ''): void => {
    if (cls === 'term-err') lastSegmentHadError = true;
    if (ioStack.current().stdoutFd !== 1) {
      HR_HOST_SDK.sys.pipeWrite(ioStack.current().stdoutFd, text + '\n');
      return;
    }
    const l = document.createElement('div');
    l.className = `term-line ${cls}`;
    l.textContent = text;
    outputEl.appendChild(l);
    scrollToBottom();
  };

  const printHtml = (html: string): void => {
    if (ioStack.current().stdoutFd !== 1) {
      HR_HOST_SDK.sys.pipeWrite(ioStack.current().stdoutFd, stripHtml(html) + '\n');
      return;
    }
    const l = document.createElement('div');
    l.className = 'term-line';
    l.innerHTML = html;
    outputEl.appendChild(l);
    scrollToBottom();
  };

  const readStdinLines = (): string[] => {
    if (ioStack.current().stdinFd === 0) return [];
    const raw = new TextDecoder().decode(HR_HOST_SDK.sys.pipeRead(ioStack.current().stdinFd));
    if (!raw) return [];
    const lines = raw.split('\n');
    if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
    return lines;
  };

  const readFileOrStdinLines = (fileArg?: string): string[] => {
    if (fileArg) {
      const c = HR_HOST_SDK.fs.readFile(resolveShellPath(fileArg));
      if (c === null) return [];
      const s = typeof c === 'string' ? c : new TextDecoder().decode(c);
      const lines = s.split('\n');
      if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
      return lines;
    }
    return readStdinLines();
  };

  const dispatchSingleCommand = (cmdStr: string): void | Promise<void> => {
    const cmd = cmdStr.trim();
    if (!cmd) return;
    const words = tokenizeShellWords(cmd);
    if (words.length === 0) return;
    const [action, ...args] = words;
    const actionLower = (action || '').toLowerCase();

    const builtinRes = dispatchBuiltinDiagnosticCommand(actionLower, args, {
      wm,
      resolveShellPath,
      printLine,
      printHtml,
      isStdoutPiped: () => ioStack.current().stdoutFd !== 1,
      dispatchSingleCommand,
    });
    if (builtinRes.handled) {
      return builtinRes.pending;
    }

    switch (actionLower) {
      case 'cd': {
        const target = args[0];
        if (!target || target === '~') {
          cwd = '/home';
          updatePrompt();
          break;
        }
        const targetPath = resolveShellPath(target);
        const node = VFS_INSTANCE.resolvePath(targetPath);
        if (!node && KERNEL_EXFAT_SYNCED && (targetPath === '/mnt/exfat' || targetPath.startsWith('/mnt/exfat/'))) {
          return hydrateExfatDirectoryFromKernel(targetPath).then(() => {
            const loaded = VFS_INSTANCE.resolvePath(targetPath);
            if (!loaded || loaded.type !== 'dir') {
              printLine(`cd: ${target}: No such file or directory`, 'term-err');
            } else {
              cwd = targetPath;
              updatePrompt();
            }
          });
        }
        if (!node) {
          printLine(`cd: ${target}: No such file or directory`, 'term-err');
        } else if (node.type !== 'dir') {
          printLine(`cd: ${target}: not a directory`, 'term-err');
        } else {
          cwd = targetPath;
          updatePrompt();
        }
        break;
      }

      case 'pwd':
        printLine(cwd);
        break;

      case 'edit': {
        const rawTarget = args[0];
        if (!rawTarget) {
          printLine('Usage: edit <file_path>', 'term-err');
          break;
        }
        const targetPath = resolveShellPath(rawTarget);
        const rawRead = HR_HOST_SDK.fs.readFile(targetPath);
        const content =
          rawRead === null
            ? ''
            : typeof rawRead === 'string'
            ? rawRead
            : new TextDecoder().decode(rawRead);
        if (!content && targetPath.startsWith('/mnt/exfat/')) {
          return readKernelExfatTextAsync(targetPath).then(kernTxt => {
            if (wm) openFileInEditor(wm, targetPath, kernTxt ?? '');
            printLine(`✓ Opened ${targetPath} in HR-Code 6.0`);
          });
        }
        if (wm) openFileInEditor(wm, targetPath, content);
        printLine(`✓ Opened ${targetPath} in HR-Code 6.0`);
        break;
      }

      case 'touch': {
        const rawTarget = args[0];
        if (!rawTarget) {
          printLine('touch: missing file operand', 'term-err');
          break;
        }
        const targetPath = resolveShellPath(rawTarget);
        HR_HOST_SDK.fs.writeFile(targetPath, '');
        void writeKernelExfatFileAsync(targetPath, '');
        printLine(`✓ Created file ${targetPath}`);
        break;
      }

      case 'mkdir': {
        const rawTarget = args[0];
        if (!rawTarget) {
          printLine('mkdir: missing operand', 'term-err');
          break;
        }
        const targetPath = resolveShellPath(rawTarget);
        if (!VFS_INSTANCE.mkdir(targetPath)) {
          printLine(`mkdir: cannot create directory '${rawTarget}'`, 'term-err');
          break;
        }
        if (targetPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
          return mkdirKernelExfatAsync(targetPath).then(ok => {
            if (ok) {
              printLine(`✓ Created directory ${targetPath} (EL0t ExFAT)`);
            } else {
              VFS_INSTANCE.removeNode(targetPath);
              printLine(`mkdir: cannot create '${rawTarget}': ExFAT disk error or exists`, 'term-err');
            }
          });
        }
        printLine(`✓ Created directory ${targetPath}`);
        break;
      }

      case 'rmdir':
      case 'rm':
      case 'del': {
        const rawTarget = args[0];
        if (!rawTarget) {
          printLine(`${actionLower}: missing operand`, 'term-err');
          break;
        }
        const targetPath = resolveShellPath(rawTarget);
        if (targetPath === '/') {
          printLine(`${actionLower}: refusing to remove '/'`, 'term-err');
          break;
        }
        const removeLocalNode = (): boolean => {
          const node = VFS_INSTANCE.resolvePath(targetPath);
          if (!node) return false;
          if (node.type === 'dir') {
            if (Object.keys(node.children).length > 0) return false;
            return VFS_INSTANCE.removeNode(targetPath);
          }
          const deleted = HR_HOST_SDK.fs.deleteFile(targetPath);
          return VFS_INSTANCE.removeNode(targetPath) || deleted;
        };
        if (targetPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
          return deleteKernelExfatAsync(targetPath).then(res => {
            if (res.ok) {
              HR_HOST_SDK.fs.deleteFile(targetPath);
              VFS_INSTANCE.removeNode(targetPath);
              printLine(`✓ Removed ${targetPath} (EL0t ExFAT)`);
            } else if (res.reason === 'not_found' && VFS_INSTANCE.resolvePath(targetPath)) {
              if (removeLocalNode()) printLine(`✓ Removed ${targetPath}`);
              else printLine(`${actionLower}: cannot remove '${rawTarget}': Directory not empty`, 'term-err');
            } else {
              printLine(`${actionLower}: cannot remove '${rawTarget}': ${res.reason || 'error'}`, 'term-err');
            }
          });
        }
        const existing = VFS_INSTANCE.resolvePath(targetPath);
        if (!existing) {
          printLine(`${actionLower}: cannot remove '${rawTarget}': No such file or directory`, 'term-err');
        } else if (existing.type === 'dir' && Object.keys(existing.children).length > 0) {
          printLine(`${actionLower}: cannot remove '${rawTarget}': Directory not empty`, 'term-err');
        } else if (removeLocalNode()) {
          printLine(`✓ Removed ${targetPath}`);
        } else {
          printLine(`${actionLower}: cannot remove '${rawTarget}': Failed`, 'term-err');
        }
        break;
      }

      case 'mv':
      case 'ren': {
        const rawFrom = args[0];
        const rawTo = args[1];
        if (!rawFrom || !rawTo) {
          printLine(`Usage: ${actionLower} <src> <dst>`, 'term-err');
          break;
        }
        const fromPath = resolveShellPath(rawFrom);
        const toPath = resolveShellPath(rawTo);
        const srcOnExfat = fromPath.startsWith('/mnt/exfat/');
        const dstOnExfat = toPath.startsWith('/mnt/exfat/');
        if (srcOnExfat && dstOnExfat && KERNEL_EXFAT_SYNCED) {
          return renameKernelExfatAsync(fromPath, toPath).then(res => {
            if (res.ok) {
              const moved = VFS_INSTANCE.moveNode(fromPath, toPath);
              if (moved.ok) printLine(`✓ Moved ${fromPath} -> ${toPath} (EL0t ExFAT)`);
              else printLine(`✓ Moved on ExFAT (${moved.reason || 'vfs sync skipped'})`);
            } else {
              printLine(`${actionLower}: ${res.reason || 'rename failed'}`, 'term-err');
            }
          });
        }
        if (srcOnExfat !== dstOnExfat && KERNEL_EXFAT_SYNCED) {
          const srcNode = VFS_INSTANCE.resolvePath(fromPath);
          if (!srcNode) {
            printLine(`${actionLower}: cannot stat '${rawFrom}': No such file or directory`, 'term-err');
            break;
          }
          if (srcNode.type === 'dir') {
            printLine(`${actionLower}: cross-mount directory move unsupported`, 'term-err');
            break;
          }
          const rawData = HR_HOST_SDK.fs.readFile(fromPath);
          const textData =
            rawData === null
              ? ''
              : typeof rawData === 'string'
                ? rawData
                : new TextDecoder().decode(rawData);
          if (dstOnExfat) {
            return writeKernelExfatFileAsync(toPath, textData).then(ok => {
              if (!ok) {
                printLine(`${actionLower}: ExFAT write failed for '${rawTo}'`, 'term-err');
                return;
              }
              const moved = VFS_INSTANCE.moveNode(fromPath, toPath);
              if (moved.ok) printLine(`✓ Moved ${fromPath} -> ${toPath} (EL0t ExFAT)`);
              else printLine(`${actionLower}: ${moved.reason || 'move failed'}`, 'term-err');
            });
          }
          return deleteKernelExfatAsync(fromPath).then(res => {
            if (!res.ok && res.reason !== 'not_found') {
              printLine(`${actionLower}: ${res.reason || 'ExFAT delete failed'}`, 'term-err');
              return;
            }
            const moved = VFS_INSTANCE.moveNode(fromPath, toPath);
            if (moved.ok) printLine(`✓ Moved ${fromPath} -> ${toPath}`);
            else printLine(`${actionLower}: ${moved.reason || 'move failed'}`, 'term-err');
          });
        }
        const localMove = VFS_INSTANCE.moveNode(fromPath, toPath);
        if (localMove.ok) printLine(`✓ Moved ${fromPath} -> ${toPath}`);
        else printLine(`${actionLower}: cannot move '${rawFrom}' to '${rawTo}': ${localMove.reason || 'error'}`, 'term-err');
        break;
      }

      case 'write': {
        const rawTarget = args[0];
        const text = args.slice(1).join(' ');
        if (!rawTarget) {
          printLine('Usage: write <file_path> <content>', 'term-err');
          break;
        }
        const targetPath = resolveShellPath(rawTarget);
        HR_HOST_SDK.fs.writeFile(targetPath, text + '\n');
        void writeKernelExfatFileAsync(targetPath, text + '\n');
        printLine(`✓ Written ${text.length + 1} bytes to ${targetPath}`);
        break;
      }

      case 'tree': {
        const rootPath = resolveShellPath(args[0] || '.');
        const printTree = (path: string, prefix = ''): void => {
          const node = VFS_INSTANCE.resolvePath(path);
          if (!node || node.type !== 'dir') return;
          const entries = Object.keys(node.children);
          entries.forEach((name, idx) => {
            const isLast = idx === entries.length - 1;
            const child = node.children[name];
            const branch = isLast ? '└── ' : '├── ';
            const nextPrefix = prefix + (isLast ? '    ' : '│   ');
            printLine(`${prefix}${branch}${name}${child.type === 'dir' ? '/' : ''}`);
            if (child.type === 'dir') {
              printTree(`${path === '/' ? '' : path}/${name}`, nextPrefix);
            }
          });
        };
        printLine(rootPath);
        printTree(rootPath);
        break;
      }

      case 'ls':
      case 'dir': {
        let isLong = false;
        let showAll = false;
        let isOnePerLine = false;
        const pathArgs: string[] = [];
        for (const a of args) {
          if (a.startsWith('-')) {
            if (a.includes('l')) isLong = true;
            if (a.includes('a')) showAll = true;
            if (a.includes('1')) isOnePerLine = true;
          } else {
            pathArgs.push(a);
          }
        }
        const isPipedStdout = ioStack.current().stdoutFd !== 1;
        const targetPath = resolveShellPath(pathArgs[0] || '.');
        const emitListing = (): void => {
          const node = VFS_INSTANCE.resolvePath(targetPath);
          if (!node) {
            printLine(`ls: cannot access '${pathArgs[0] || '.'}': No such file or directory`, 'term-err');
          } else if (node.type === 'file') {
            if (isLong) {
              printLine(
                `${node.attributes || '-rw-r--r--'}  1 user root ${node.size.toString().padStart(8, ' ')} ${node.dateModified || 'Aug 27 00:52'} ${node.name}`
              );
            } else if (isPipedStdout || isOnePerLine) {
              printLine(node.name);
            } else {
              printLine(`${node.name}  (${node.size} B)`);
            }
          } else {
            const entries = Object.keys(node.children)
              .filter(k => showAll || !k.startsWith('.'))
              .map(k => node.children[k]);
            if (entries.length === 0) {
              if (!isPipedStdout && !isOnePerLine) {
                printLine('(empty directory)');
              }
            } else if (isLong) {
              entries.forEach(e => {
                const isDir = e.type === 'dir';
                const attr = e.attributes || (isDir ? 'drwxr-xr-x' : '-rw-r--r--');
                const sizeStr = isDir ? '    4096' : e.size.toString().padStart(8, ' ');
                const nameStr = isDir ? `${e.name}/` : e.name;
                printLine(`${attr}  1 user root ${sizeStr} ${e.dateModified || 'Aug 27 00:52'} ${nameStr}`);
              });
            } else if (isPipedStdout || isOnePerLine) {
              entries.forEach(e => {
                printLine(e.type === 'dir' ? `${e.name}/` : e.name);
              });
            } else {
              const formatted = entries.map(e => (e.type === 'dir' ? `${e.name}/` : e.name));
              printLine(formatted.join('  '));
            }
          }
        };
        if (KERNEL_EXFAT_SYNCED && (targetPath === '/mnt/exfat' || targetPath.startsWith('/mnt/exfat/'))) {
          return hydrateExfatDirectoryFromKernel(targetPath).then(() => emitListing());
        }
        emitListing();
        break;
      }

      case 'grep': {
        const nonFlag = args.filter(a => !a.startsWith('-'));
        const pat = (nonFlag[0] || '').replace(/^['"]|['"]$/g, '');
        const lines = readFileOrStdinLines(nonFlag[1]);
        lines
          .filter(l => l.includes(pat) || l.toLowerCase().includes(pat.toLowerCase()))
          .forEach(l => printLine(l));
        break;
      }

      case 'wc': {
        const fileArg = args.find(a => !a.startsWith('-'));
        const lines = readFileOrStdinLines(fileArg);
        const joined = lines.join('\n') + (lines.length > 0 ? '\n' : '');
        const words = joined.trim() ? joined.trim().split(/\s+/).length : 0;
        if (args.includes('-l')) printLine(`${lines.length}`);
        else if (args.includes('-w')) printLine(`${words}`);
        else if (args.includes('-c')) printLine(`${joined.length}`);
        else printLine(`${lines.length} ${words} ${joined.length}`);
        break;
      }

      case 'head':
      case 'tail': {
        const { count, fileArg } = parseHeadTailArgs(args);
        const lines = readFileOrStdinLines(fileArg);
        const sliced = actionLower === 'head' ? lines.slice(0, count) : count === 0 ? [] : lines.slice(-count);
        sliced.forEach(l => printLine(l));
        break;
      }

      case 'cat':
      case 'type': {
        const rawTarget = args[0];
        if (!rawTarget) {
          if (ioStack.current().stdinFd !== 0) {
            readStdinLines().forEach(l => printLine(l));
          } else {
            printLine('cat: missing file operand', 'term-err');
          }
          break;
        }
        const targetPath = resolveShellPath(rawTarget);
        const content = HR_HOST_SDK.fs.readFile(targetPath);
        if ((content === null || content === '') && targetPath.startsWith('/mnt/exfat/')) {
          return readKernelExfatTextAsync(targetPath).then(kernTxt => {
            if (kernTxt === null) {
              if (content === '') return;
              printLine(`cat: ${rawTarget}: No such file or directory`, 'term-err');
              return;
            }
            const ext = targetPath.split('.').pop()?.toLowerCase();
            if (['wasm', 'elf', 'ttf', 'png', 'img'].includes(ext || '')) {
              printLine(`[Binary File: ${targetPath.split('/').pop()}, ${kernTxt.length} bytes]`);
            } else {
              kernTxt.replace(/\n$/, '').split('\n').forEach(line => printLine(line));
            }
          });
        }
        if (content !== null) {
          const ext = targetPath.split('.').pop()?.toLowerCase();
          if (['wasm', 'elf', 'ttf', 'png', 'img'].includes(ext || '')) {
            const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
            printLine(`[Binary File: ${targetPath.split('/').pop()}, ${bytes.length} bytes]`);
            const previewLen = Math.min(32, bytes.length);
            let hexStr = '';
            let asciiStr = '';
            for (let i = 0; i < previewLen; i++) {
              const b = bytes[i];
              hexStr += b.toString(16).padStart(2, '0') + ' ';
              asciiStr += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
            }
            printLine(`  00000000: ${hexStr.trim()} |${asciiStr}|`);
          } else {
            const str = typeof content === 'string' ? content : new TextDecoder().decode(content);
            str.replace(/\n$/, '').split('\n').forEach(line => printLine(line));
          }
        } else {
          printLine(`cat: ${rawTarget}: No such file or directory`, 'term-err');
        }
        break;
      }

      case 'echo': {
        printLine(args.join(' '));
        break;
      }

      case 'clear':
        outputEl.innerHTML = '';
        break;

      case 'exit':
        wm?.closeWindow(AppId.Terminal);
        break;

      case 'install':
      case 'gpt':
        runGptSystemInstaller(args, printLine);
        break;

      default: {
        if (!action) break;
        const registry: AppDefinition[] = (typeof window !== 'undefined' ? window.APPS : []) || [];
        const cleanCmd = actionLower.replace(/^\/bin\//i, '').replace(/\.(exe|elf|bin)$/i, '');
        const matchedApp = registry.find(
          a =>
            a.id.toLowerCase() === cleanCmd ||
            a.id.toLowerCase().replace(/^app-/, '') === cleanCmd ||
            a.name.toLowerCase() === cleanCmd ||
            (a.binaryPath && a.binaryPath.toLowerCase() === actionLower) ||
            (a.cliAliases &&
              a.cliAliases.some(al => al.toLowerCase().replace(/\.(exe|elf|bin)$/i, '') === cleanCmd))
        );
        if (matchedApp) {
          if (wm) matchedApp.launch(wm, args);
          else {
            window.dispatchEvent(
              new CustomEvent(ShellEvent.LaunchApp, {
                detail: args.length > 0 ? { appId: matchedApp.id, args } : { appId: matchedApp.id },
              })
            );
          }
          printLine(`✓ Launched ${matchedApp.name} (${matchedApp.binaryPath || matchedApp.id}).`);
          break;
        }
        const resolvedPath = resolveShellPath(action);
        if (actionLower.endsWith('.wasm')) {
          const candidates = [resolvedPath, `/mnt/exfat/${action.split(/[/\\]/).pop() || action}`, action];
          return (async () => {
            let mod: { name: string; bytes: Uint8Array } | null = null;
            for (const cand of candidates) {
              mod = await resolveWasmModuleForExecution(cand);
              if (mod) break;
            }
            if (!mod) {
              printLine(`bash: ${action}: WebAssembly binary not found`, 'term-err');
              return;
            }
            const res = await executeWasiModuleHeadless(mod.bytes, mod.name, args, cwd);
            res.outputLines.forEach(l => printLine(l, res.ok ? '' : 'term-err'));
            if (ioStack.current().stdoutFd === 1) {
              printLine(`[wasi] ${res.exitLabel} (${res.elapsedMs.toFixed(2)} ms)`, res.ok ? '' : 'term-err');
            }
          })();
        }
        const fileContent = HR_HOST_SDK.fs.readFile(resolvedPath);
        if (fileContent !== null && (resolvedPath.endsWith('.hrapp') || resolvedPath.endsWith('.hr'))) {
          const str = typeof fileContent === 'string' ? fileContent : new TextDecoder().decode(fileContent);
          const isPkg = str.trimStart().startsWith('{') || /^\s*(?:~\/\/~[^\n]*\n|\s)*app\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(str);
          if (isPkg) {
            const compiled = HrCompiler.compile(str);
            if (compiled.success && compiled.package && wm) {
              HrAppInstaller.installAndLaunch(compiled.package, wm, true);
              printLine(`✓ Launched ${compiled.package.manifest.name} from ${resolvedPath}.`);
              break;
            }
          } else {
            return dispatchSingleCommand(`hr run ${resolvedPath} ${args.join(' ')}`.trim());
          }
        }
        printLine(`bash: ${action}: command not found. Type 'help'.`, 'term-err');
        break;
      }
    }
  };

  const executeSinglePipeline = (segmentCmd: string): void | Promise<void> => {
    const trimmed = segmentCmd.trim();
    if (!trimmed) return;
    const parsedRedir = parseUnquotedRedirection(trimmed);
    const cmdBody = parsedRedir.redirectTarget ? parsedRedir.cmdBody : trimmed;
    const redirectTarget = parsedRedir.redirectTarget;
    const pipeStages = splitByUnquotedPipe(cmdBody);

    if (pipeStages.length > 1 || redirectTarget) {
      return executeStreamingPipeline(
        pipeStages,
        redirectTarget,
        ioStack,
        dispatchSingleCommand,
        resolveShellPath,
        printLine,
        parsedRedir.append
      );
    }

    return dispatchSingleCommand(trimmed);
  };

  const executeCommand = (rawCmd: string): void | Promise<void> => {
    const fullCmd = rawCmd.trim();
    printLine(`${getPromptText()} ${rawCmd}`, 'user-cmd');
    if (!fullCmd) return;
    cmdHistory.push(fullCmd);
    historyIdx = cmdHistory.length;

    const chainSegments = splitCommandChain(fullCmd);
    if (chainSegments.length === 0) return;
    lastSegmentHadError = false;
    if (chainSegments.length === 1) {
      return executeSinglePipeline(chainSegments[0].command);
    }

    const runFromIndex = (startIdx: number): void | Promise<void> => {
      for (let i = startIdx; i < chainSegments.length; i++) {
        const seg = chainSegments[i];
        if (seg.operator === 'and' && lastSegmentHadError) {
          continue;
        }
        lastSegmentHadError = false;
        const res = executeSinglePipeline(seg.command);
        if (res && typeof (res as Promise<void>).then === 'function') {
          return Promise.resolve(res)
            .catch((err: unknown) => {
              lastSegmentHadError = true;
              console.warn('[Terminal] Chained command error:', err);
            })
            .then(() => runFromIndex(i + 1));
        }
      }
      return undefined;
    };

    return runFromIndex(0);
  };

  const clearTerminalScreen = (): void => {
    outputEl.innerHTML = '';
    scrollToBottom();
  };

  const cancelCurrentInputLine = (): void => {
    printLine(`${getPromptText()} ${inputEl.value}^C`, 'user-cmd');
    inputEl.value = '';
    historyIdx = cmdHistory.length;
    renderTermCursor(0);
    scrollToBottom();
  };

  let cmdQueue: Promise<void> = Promise.resolve();
  let cmdRunning = false;
  const enqueueCommand = (cmd: string): void => {
    if (!cmdRunning) {
      const res = executeCommand(cmd);
      scrollToBottom();
      if (res && typeof (res as Promise<void>).then === 'function') {
        cmdRunning = true;
        cmdQueue = Promise.resolve(res)
          .catch(err => {
            console.warn('[Terminal] Async command error:', err);
          })
          .finally(() => {
            cmdRunning = false;
            scrollToBottom();
          });
      }
      return;
    }
    cmdQueue = cmdQueue
      .then(() => {
        cmdRunning = true;
        return executeCommand(cmd);
      })
      .catch(err => {
        console.warn('[Terminal] Queued command error:', err);
      })
      .finally(() => {
        cmdRunning = false;
        scrollToBottom();
      });
  };

  TERMINAL_RUN_HOOKS.set(body, (cmd: string) => {
    inputEl.value = '';
    renderTermCursor(0);
    enqueueCommand(cmd);
  });

  inputEl.oninput = () => renderTermCursor();
  inputEl.onkeyup = () => renderTermCursor();
  inputEl.onfocus = () => renderTermCursor();

  inputEl.onkeydown = (e: KeyboardEvent) => {
    if ((e.ctrlKey || e.metaKey) && (e.key === 'l' || e.key === 'L')) {
      e.preventDefault();
      e.stopPropagation();
      clearTerminalScreen();
      return;
    }
    if (e.ctrlKey && !e.metaKey && (e.key === 'c' || e.key === 'C')) {
      const hasInputSel =
        typeof inputEl.selectionStart === 'number' &&
        typeof inputEl.selectionEnd === 'number' &&
        inputEl.selectionEnd > inputEl.selectionStart;
      const winSel =
        typeof window !== 'undefined' && typeof window.getSelection === 'function'
          ? window.getSelection()
          : null;
      const hasDomSel = Boolean(winSel && winSel.toString().length > 0);
      if (!hasInputSel && !hasDomSel) {
        e.preventDefault();
        e.stopPropagation();
        cancelCurrentInputLine();
        return;
      }
    }
    if (e.key === 'Enter') {
      const cmd = inputEl.value;
      inputEl.value = '';
      enqueueCommand(cmd);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cmdHistory.length > 0) {
        historyIdx = historyIdx > 0 ? historyIdx - 1 : 0;
        inputEl.value = cmdHistory[historyIdx] || '';
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (cmdHistory.length > 0) {
        if (historyIdx < cmdHistory.length - 1) {
          historyIdx++;
          inputEl.value = cmdHistory[historyIdx] || '';
        } else {
          historyIdx = cmdHistory.length;
          inputEl.value = '';
        }
      }
    } else if (e.key === 'Tab') {
      e.preventDefault();
      const val = inputEl.value;
      const parts = val.split(' ');
      if (parts.length <= 1) {
        const current = val.trim();
        const match = KNOWN_SHELL_COMMANDS.find(c => c.startsWith(current) && c !== current);
        if (match) inputEl.value = match + ' ';
      } else {
        const lastPart = parts[parts.length - 1];
        const slashIdx = lastPart.lastIndexOf('/');
        const searchDir = slashIdx !== -1 ? resolveShellPath(lastPart.slice(0, slashIdx) || '/') : cwd;
        const prefix = slashIdx !== -1 ? lastPart.slice(slashIdx + 1) : lastPart;
        const entries: VfsNode[] = HR_HOST_SDK.fs.listDirectory(searchDir);
        const match = entries.find((entry: VfsNode) => entry.name.startsWith(prefix) && entry.name !== prefix);
        if (match) {
          const baseDirPart = slashIdx !== -1 ? lastPart.slice(0, slashIdx + 1) : '';
          parts[parts.length - 1] = baseDirPart + match.name + (match.type === 'dir' ? '/' : ' ');
          inputEl.value = parts.join(' ');
        }
      }
    }
    renderTermCursor();
  };

  if (containerEl) {
    containerEl.onclick = () => {
      const sel =
        typeof window !== 'undefined' && typeof window.getSelection === 'function'
          ? window.getSelection()
          : null;
      if (!sel || sel.toString().length === 0) {
        if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof inputEl.focus === 'function') inputEl.focus();
        renderTermCursor();
      }
    };
  }

  const unfocusedCtrl = bindUnfocusedTerminalKeydown(
    body,
    inputEl,
    executeCommand,
    scrollToBottom,
    clearTerminalScreen,
    cancelCurrentInputLine,
    idx => renderTermCursor(idx)
  );

  const hostWinEl =
    typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null;
  const closeWinTarget = hostWinEl || wm?.getWindow(AppId.Terminal)?.element || null;
  if (closeWinTarget) {
    WINDOW_CLOSE_HOOKS.set(closeWinTarget, () => {
      if (blinkResumeTimer !== null) {
        clearTimeout(blinkResumeTimer);
        blinkResumeTimer = null;
      }
      if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof document !== 'undefined') {
        const activeEl = document.activeElement as HTMLElement | null;
        if (
          activeEl &&
          activeEl !== document.body &&
          (activeEl === inputEl ||
            (typeof closeWinTarget.contains === 'function' && closeWinTarget.contains(activeEl)) ||
            (typeof body.contains === 'function' && body.contains(activeEl))) &&
          typeof activeEl.blur === 'function'
        ) {
          activeEl.blur();
        }
      }
      unfocusedCtrl.cleanup();
      TERMINAL_RUN_HOOKS.delete(body);
      inputEl.onkeydown = null;
      inputEl.oninput = null;
      inputEl.onkeyup = null;
      inputEl.onfocus = null;
      if (containerEl) containerEl.onclick = null;
      inputEl.value = '';
      renderTermCursor(0);
      outputEl.innerHTML = TERMINAL_STARTUP_BANNER_HTML;
      if (promptEl) promptEl.textContent = 'C:\\Documents and Settings\\CosmoPilot>';
      solidifyDomSurfaces(outputEl);
      if (containerEl) containerEl.scrollTop = 0;
      BOUND_DOM_ELEMENTS.delete(body);
    });
  }
}

export const TerminalApp: AppDefinition = {
  id: AppId.Terminal,
  name: 'Terminal',
  subtitle: 'Command Prompt',
  category: 'Accessories',
  binaryPath: '/bin/sh',
  iconSvg: SVG_ICONS.xpCmd || SVG_ICONS.terminal,
  windowIconSvg: SVG_ICONS.terminal,
  iconBg: 'transparent',
  iconGlow: '#888888',
  defaultWidth: 580,
  defaultHeight: 360,
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: 'Command Prompt',
  desktopShortcut: true,
  desktopShortcutLabel: 'Command Prompt',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #000000; border: 2px solid #d4d0c8; border-top: 4px solid #0054e3;"><span style="color:#cccccc;font-family:monospace;font-size:9px;font-weight:bold;">&gt;_</span><span style="display:none;">${SVG_ICONS.terminal}</span></div>`,
  cliAliases: ['cmd', 'terminal', 'sh', 'bash'],
  hotkeys: ['F7', 'f7', '7', 'Digit7', 'Numpad7'],
  ctrlAltShortcut: 't',
  renderStaticHtml: () => renderTerminalHtml(),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) =>
    bindTerminalControls(bodyEl, wm),
  launch: (wm, args?: string[]) => {
    const winState = wm.openWindow({
      id: AppId.Terminal,
      appId: AppId.Terminal,
      binaryPath: '/bin/sh',
      title: 'Command Prompt',
      iconSvg: SVG_ICONS.terminal,
      iconBg: 'transparent',
      width: 580,
      height: 360,
      x: 150,
      y: 60,
      contentRenderer: body => {
        applySolidSurface(body, '#000000');
        body.style.border = '1px solid #000000';
        body.style.boxSizing = 'border-box';
        if (!body.querySelector('.terminal-container')) {
          body.innerHTML = renderTerminalHtml();
          solidifyDomSurfaces(body);
        } else if (!BOUND_DOM_ELEMENTS.has(body)) {
          const out = body.querySelector('.terminal-output') as HTMLElement | null;
          const inp = body.querySelector('.term-input') as HTMLInputElement | null;
          const prm = body.querySelector('.term-prompt') as HTMLElement | null;
          if (out) {
            out.innerHTML = TERMINAL_STARTUP_BANNER_HTML;
            solidifyDomSurfaces(out);
          }
          if (inp) inp.value = '';
          if (prm) prm.textContent = 'C:\\Documents and Settings\\CosmoPilot>';
        }
        bindTerminalControls(body, wm);
      },
    });
    if (args && args.length > 0 && args[0] && winState?.element) {
      const bodyEl = winState.element.querySelector('.window-body') as HTMLElement | null;
      const hook = bodyEl ? TERMINAL_RUN_HOOKS.get(bodyEl) : undefined;
      if (hook) hook(args.join(' '));
    }
  },
};

if (typeof window !== 'undefined') {
  window.renderTerminalHtml = renderTerminalHtml;
  window.bindTerminalControls = bindTerminalControls;
}
