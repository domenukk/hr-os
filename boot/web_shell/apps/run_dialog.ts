/**
 * HR-OS Cobalt Run Dialog
 * =====================
 * Authentic implementation of the classic Win+R / Start -> Run dialog.
 * Supports executing internal apps, commands, URLs, and file paths.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  ShellEvent,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WindowManagerInterface,
} from '../core/types';
import { applySolidSurface, isStandardRgbBrowser, solidifyDomSurfaces } from '../core/surface';
import { VFS_INSTANCE } from '../core/vfs';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { HrAppInstaller, HrCompiler } from '../core/hr_sdk';
import { openFileInEditor } from './editor';
import { SVG_ICONS } from '../ui/icons';
import { AUDIO_ENGINE } from '../core/audio';

function normalizeRunFilePath(rawInput: string): { resolvedPath: string; isDirectory: boolean; exists: boolean } {
  let cleaned = rawInput.trim().replace(/^(['"])([\s\S]*)\1$/, '$2').trim();
  if (/^[Cc]:[\\/]/.test(cleaned)) {
    const sub = cleaned.slice(3).replace(/\\/g, '/').replace(/^\/+/, '');
    cleaned = sub ? `/mnt/exfat/${sub}` : '/mnt/exfat';
  } else if (cleaned === 'C:' || cleaned === 'c:') {
    cleaned = '/mnt/exfat';
  } else if (cleaned === '~') {
    cleaned = '/home';
  } else if (cleaned.startsWith('~/')) {
    cleaned = `/home/${cleaned.slice(2)}`;
  }
  const candidates = cleaned.startsWith('/')
    ? [cleaned.replace(/\/+/g, '/')]
    : [`/mnt/exfat/${cleaned}`, `/home/${cleaned}`, `/bin/${cleaned}`];
  for (const cand of candidates) {
    const vfsNode = VFS_INSTANCE.resolvePath(cand);
    if (vfsNode) {
      return { resolvedPath: cand, isDirectory: vfsNode.type === 'dir', exists: true };
    }
    const exfatData = EXFAT_SERVICE.readFile(cand);
    if (exfatData !== null) {
      return { resolvedPath: cand, isDirectory: false, exists: true };
    }
  }
  return { resolvedPath: candidates[0], isDirectory: false, exists: false };
}

export function extractFileExtension(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/').replace(/\/+$/, '');
  const baseName = normalized.split('/').pop() || '';
  const dotIdx = baseName.lastIndexOf('.');
  if (dotIdx <= 0 || dotIdx >= baseName.length - 1) return '';
  return baseName.slice(dotIdx + 1).toLowerCase();
}

export function resolveAppByCommand(rawCmd: string, apps?: AppDefinition[]): AppDefinition | undefined {
  const trimmed = rawCmd.trim().replace(/^(['"])([\s\S]*)\1$/, '$2').trim();
  const normalizedLower = trimmed.toLowerCase();
  const clean = normalizedLower.replace(/^\/bin\//i, '').replace(/\.(exe|elf|bin|hrapp)$/i, '');
  if (!clean) return undefined;
  const registry: AppDefinition[] = apps || (typeof window !== 'undefined' ? window.APPS : []) || [];
  return registry.find(a => {
    const idLower = a.id.toLowerCase();
    const shortId = idLower.replace(/^app-/, '');
    const nameLower = a.name.toLowerCase();
    if (idLower === clean || shortId === clean || nameLower === clean) return true;
    if (
      a.binaryPath &&
      (a.binaryPath.toLowerCase() === normalizedLower ||
        a.binaryPath.toLowerCase().replace(/^\/bin\//i, '').replace(/\.(exe|elf|bin)$/i, '') === clean)
    ) {
      return true;
    }
    if (a.startMenuLabel && a.startMenuLabel.replace(/<[^>]*>/g, '').toLowerCase() === clean) return true;
    if (a.desktopShortcutLabel && a.desktopShortcutLabel.toLowerCase() === clean) return true;
    if (
      a.cliAliases &&
      a.cliAliases.some(
        alias =>
          alias.toLowerCase() === normalizedLower ||
          alias.toLowerCase().replace(/\.(exe|elf|bin)$/i, '') === clean
      )
    ) {
      return true;
    }
    return false;
  });
}

const BOUND_RUN_BODIES = new WeakSet<HTMLElement>();
const RUN_RESET_HOOKS = new WeakMap<HTMLElement, () => void>();

export function renderRunDialogHtml(): string {
  return `
    <div class="run-container xp-run-dialog" style="padding:14px 16px;font-family:DejaVu Sans,sans-serif;font-size:11px;color:#111827;display:flex;flex-direction:column;gap:12px;user-select:none;background-color: #ece9d8; border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;height:100%;">
      <div style="display:flex;align-items:center;gap:12px;">
        <div style="width:36px;height:36px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">
          ${SVG_ICONS.xpRun}
        </div>
        <div style="line-height:1.4;color:#111827;">
          Open an application, folder, or URL.
        </div>
      </div>

      <div style="display:flex;align-items:center;gap:10px;margin-top:2px;">
        <label for="run-dialog-input" style="font-weight:normal;white-space:nowrap;color:#111827;"><u>O</u>pen:</label>
        <div style="flex:1;position:relative;display:flex;">
          <input id="run-dialog-input" type="text" autocomplete="off" spellcheck="false"
            value="calc"
            style="flex:1;height:22px;border:1px solid #7f9db9;padding:2px 6px;font-family:DejaVu Sans,sans-serif;font-size:11px;outline:none;background:#fff;color:#111827;border-radius: 0;box-sizing:border-box;" />
          <button id="run-dropdown-btn" title="Recent Commands" style="width:18px;height:22px;border:1px solid #7f9db9;border-left:none;background:#c1d2ee;color:#1e395b;font-size:9px;cursor:pointer;padding:0;">&#9662;</button>
        </div>
      </div>

      <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:8px;">
        <button id="run-btn-ok" style="min-width:75px;height:23px;font-family:DejaVu Sans,sans-serif;font-size:11px;border:1px solid #003c74;background:#ece9d8;box-shadow: none;border-radius: 0;cursor:pointer;outline:none;font-weight:bold;color:#111827;">OK</button>
        <button id="run-btn-cancel" style="min-width:75px;height:23px;font-family:DejaVu Sans,sans-serif;font-size:11px;border:1px solid #7f9db9;background:#ece9d8;box-shadow: none;border-radius: 0;cursor:pointer;outline:none;color:#111827;">Cancel</button>
        <button id="run-btn-browse" style="min-width:75px;height:23px;font-family:DejaVu Sans,sans-serif;font-size:11px;border:1px solid #7f9db9;background:#ece9d8;box-shadow: none;border-radius: 0;cursor:pointer;outline:none;color:#111827;"><u>B</u>rowse...</button>
      </div>
    </div>
  `;
}

export function bindRunControls(body: HTMLElement, wm: WindowManagerInterface): void {
  const input = body.querySelector('#run-dialog-input') as HTMLInputElement;
  if (!input) return;
  const focusSelectInput = (): void => {
    if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser()) {
      if (typeof input.focus === 'function') input.focus();
      if (typeof input.select === 'function') input.select();
    }
  };

  let servoCursorPos = (input.value || '').length;
  let replaceOnNextChar = true;
  const resetRunPromptState = (): void => {
    replaceOnNextChar = true;
    servoCursorPos = (input.value || '').length;
    focusSelectInput();
  };

  if (BOUND_RUN_BODIES.has(body)) {
    RUN_RESET_HOOKS.get(body)?.();
    return;
  }
  BOUND_RUN_BODIES.add(body);
  RUN_RESET_HOOKS.set(body, resetRunPromptState);

  const btnOk = body.querySelector('#run-btn-ok') as HTMLButtonElement;
  const btnCancel = body.querySelector('#run-btn-cancel') as HTMLButtonElement;
  const btnBrowse = body.querySelector('#run-btn-browse') as HTMLButtonElement;

  const executeCommand = () => {
    const rawCmd = (input.value || '').trim();
    if (!rawCmd) return;

    const cmd = rawCmd.toLowerCase();
    wm.closeWindow(AppId.Run);

    if (cmd === 'winver' || cmd === 'about') {
      AUDIO_ENGINE.playDing();
      wm.notify('HR-OS Desktop [Version 0.1.0-baremetal]\nBare-Metal Servo Engine on x86_64 Microkernel', 'info', 'About HR-OS');
    } else if (rawCmd.startsWith('http://') || rawCmd.startsWith('https://') || rawCmd.startsWith('about:')) {
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Browser } }));
      setTimeout(() => {
        window.dispatchEvent(new CustomEvent(ShellEvent.BrowserNavigate, { detail: { url: rawCmd } }));
      }, 100);
    } else {
      const tokens = rawCmd.split(/\s+/);
      const cmdToken = tokens[0] || rawCmd;
      const rawArgs = tokens.slice(1);
      const matchedApp = resolveAppByCommand(rawCmd) || (rawArgs.length > 0 ? resolveAppByCommand(cmdToken) : undefined) || resolveAppByCommand(cmdToken);
      if (matchedApp) {
        const normalizedArgs = rawArgs.map(arg =>
          arg.includes('.') || arg.startsWith('/') || /^[Cc]:/.test(arg)
            ? normalizeRunFilePath(arg).resolvedPath
            : arg
        );
        matchedApp.launch(wm, normalizedArgs);
        return;
      }
      const registry: AppDefinition[] = (typeof window !== 'undefined' && Array.isArray(window.APPS)) ? window.APPS : [];
      const pathInfo = normalizeRunFilePath(rawCmd);
      if (pathInfo.isDirectory) {
        const explorerApp = registry.find(a => a.id === AppId.Explorer);
        if (explorerApp) explorerApp.launch(wm, [pathInfo.resolvedPath]);
        else window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Explorer } }));
        return;
      }
      const ext = extractFileExtension(pathInfo.resolvedPath);
      if (ext === 'hrapp' && pathInfo.exists) {
        const rawPkg = window.hrOs?.fs.readFile(pathInfo.resolvedPath) ?? EXFAT_SERVICE.readFile(pathInfo.resolvedPath) ?? VFS_INSTANCE.readFile(pathInfo.resolvedPath);
        const compiled = rawPkg ? HrCompiler.compile(String(rawPkg)) : null;
        if (compiled?.success && compiled.package) {
          HrAppInstaller.installAndLaunch(compiled.package, wm, true);
          return;
        }
      }
      const extApp = ext
        ? registry.find(a => a.id !== AppId.Editor && a.fileExtensions && a.fileExtensions.includes(ext)) ||
          registry.find(a => a.fileExtensions && a.fileExtensions.includes(ext))
        : undefined;
      if (extApp) {
        if (extApp.id === AppId.Editor) {
          const hrFs = window.hrOs?.fs;
          const fileData =
            (hrFs ? hrFs.readFile(pathInfo.resolvedPath) : null) ??
            EXFAT_SERVICE.readFile(pathInfo.resolvedPath) ??
            VFS_INSTANCE.readFile(pathInfo.resolvedPath) ??
            '';
          openFileInEditor(wm, pathInfo.resolvedPath, String(fileData));
        } else {
          extApp.launch(wm, [pathInfo.resolvedPath]);
        }
      } else if (pathInfo.exists) {
        const fileData =
          window.hrOs?.fs.readFile(pathInfo.resolvedPath) ??
          EXFAT_SERVICE.readFile(pathInfo.resolvedPath) ??
          VFS_INSTANCE.readFile(pathInfo.resolvedPath) ??
          '';
        openFileInEditor(wm, pathInfo.resolvedPath, String(fileData));
      } else {
        AUDIO_ENGINE.playError();
        wm.notify(`Cannot find '${rawCmd}'. Make sure you typed the name correctly, and then try again.`, 'error', rawCmd);
      }
    }
  };

  if (btnOk) btnOk.onclick = executeCommand;
  if (btnCancel) btnCancel.onclick = () => wm.closeWindow(AppId.Run);
  if (btnBrowse) {
    btnBrowse.onclick = () => {
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Explorer } }));
    };
  }
  const btnDrop = body.querySelector('#run-dropdown-btn') as HTMLElement | null;
  if (btnDrop) {
    const presets = ['calc', 'cmd', 'editor', 'paint', 'minesweeper', 'taskmgr', 'diagnostics', 'remotedesk', 'wasm', 'about'];
    btnDrop.onclick = () => {
      const idx = presets.indexOf(input.value.trim().toLowerCase());
      input.value = presets[(idx + 1) % presets.length];
      resetRunPromptState();
    };
  }

  input.onkeydown = (e: KeyboardEvent) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      executeCommand();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      wm.closeWindow(AppId.Run);
    } else if (
      e.key === 'ArrowLeft' ||
      e.key === 'ArrowRight' ||
      e.key === 'Home' ||
      e.key === 'End'
    ) {
      replaceOnNextChar = false;
    } else if (
      replaceOnNextChar &&
      !e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      (e.key === 'Backspace' || e.key === 'Delete')
    ) {
      const hasFullSel =
        typeof input.selectionStart === 'number' &&
        typeof input.selectionEnd === 'number' &&
        input.selectionStart === 0 &&
        input.selectionEnd === (input.value || '').length &&
        input.selectionEnd > 0;
      replaceOnNextChar = false;
      if (!hasFullSel) {
        e.preventDefault();
        input.value = '';
        servoCursorPos = 0;
      }
    } else if (
      replaceOnNextChar &&
      !e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      e.key &&
      e.key.length === 1
    ) {
      const hasFullSel =
        typeof input.selectionStart === 'number' &&
        typeof input.selectionEnd === 'number' &&
        input.selectionStart === 0 &&
        input.selectionEnd === (input.value || '').length &&
        input.selectionEnd > 0;
      replaceOnNextChar = false;
      if (!hasFullSel) {
        e.preventDefault();
        input.value = e.key;
        servoCursorPos = 1;
        if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof input.setSelectionRange === 'function') {
          input.setSelectionRange(1, 1);
        }
      }
    }
  };

  input.onclick = () => {
    servoCursorPos = typeof input.selectionStart === 'number' ? input.selectionStart : (input.value || '').length;
    replaceOnNextChar = false;
  };

  const onGlobalKeyDown = (e: KeyboardEvent): void => {
    if (e.defaultPrevented || e.altKey) return;
    const winEl = typeof body.closest === 'function' ? body.closest('.window-frame') : null;
    if (!winEl || !winEl.classList.contains('active')) return;
    if (e.target === input) return;
    const targetTag = (e.target as HTMLElement)?.tagName;
    if (targetTag === 'INPUT' || targetTag === 'TEXTAREA') return;

    if ((e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')) {
      e.preventDefault();
      replaceOnNextChar = true;
      return;
    }
    if ((e.ctrlKey || e.metaKey) && (e.key === 'u' || e.key === 'U')) {
      e.preventDefault();
      input.value = '';
      servoCursorPos = 0;
      replaceOnNextChar = false;
      return;
    }
    if (e.ctrlKey || e.metaKey) return;

    const cur = input.value || '';
    servoCursorPos = Math.max(0, Math.min(cur.length, servoCursorPos));

    if (e.key === 'Enter') {
      e.preventDefault();
      executeCommand();
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      replaceOnNextChar = false;
      servoCursorPos = Math.max(0, servoCursorPos - 1);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      replaceOnNextChar = false;
      servoCursorPos = Math.min(cur.length, servoCursorPos + 1);
    } else if (e.key === 'Home') {
      e.preventDefault();
      replaceOnNextChar = false;
      servoCursorPos = 0;
    } else if (e.key === 'End') {
      e.preventDefault();
      replaceOnNextChar = false;
      servoCursorPos = cur.length;
    } else if (e.key === 'Backspace') {
      e.preventDefault();
      if (replaceOnNextChar) {
        input.value = '';
        servoCursorPos = 0;
        replaceOnNextChar = false;
      } else if (servoCursorPos > 0) {
        input.value = cur.slice(0, servoCursorPos - 1) + cur.slice(servoCursorPos);
        servoCursorPos--;
      }
    } else if (e.key === 'Delete') {
      e.preventDefault();
      if (replaceOnNextChar) {
        input.value = '';
        servoCursorPos = 0;
        replaceOnNextChar = false;
      } else if (servoCursorPos < cur.length) {
        input.value = cur.slice(0, servoCursorPos) + cur.slice(servoCursorPos + 1);
      }
    } else if (e.key && e.key.length === 1) {
      e.preventDefault();
      if (replaceOnNextChar) {
        input.value = e.key;
        servoCursorPos = 1;
        replaceOnNextChar = false;
      } else {
        input.value = cur.slice(0, servoCursorPos) + e.key + cur.slice(servoCursorPos);
        servoCursorPos++;
      }
    }
  };

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('keydown', onGlobalKeyDown);
  }

  const hostWinEl =
    (typeof body.closest === 'function'
      ? (body.closest('.window-frame') as HTMLElement | null)
      : null) ||
    wm?.getWindow(AppId.Run)?.element ||
    null;
  if (hostWinEl) {
    WINDOW_CLOSE_HOOKS.set(hostWinEl, () => {
      if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof document !== 'undefined') {
        const activeEl = document.activeElement as HTMLElement | null;
        if (
          activeEl &&
          activeEl !== document.body &&
          (activeEl === input ||
            (typeof hostWinEl.contains === 'function' && hostWinEl.contains(activeEl)) ||
            (typeof body.contains === 'function' && body.contains(activeEl))) &&
          typeof activeEl.blur === 'function'
        ) {
          activeEl.blur();
        }
      }
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('keydown', onGlobalKeyDown);
      }
      BOUND_RUN_BODIES.delete(body);
      BOUND_DOM_ELEMENTS.delete(body);
      RUN_RESET_HOOKS.delete(body);
    });
  }

  resetRunPromptState();
}

export const RunApp: AppDefinition = {
  id: AppId.Run,
  name: 'Run',
  subtitle: 'Execute Program',
  binaryPath: '/bin/run.elf',
  iconSvg: SVG_ICONS.xpRun,
  iconBg: 'transparent',
  category: 'System',
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: 'Run Command...',
  desktopShortcut: false,
  cliAliases: ['run', 'run.elf'],
  hotkeys: ['Home', 'home', 'r', 'R', 'KeyR'],
  dismissOnEscape: true,
  renderStaticHtml: () => renderRunDialogHtml(),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) => bindRunControls(bodyEl, wm),
  launch: (wm: WindowManagerInterface) => {
    const existing = wm.getWindow(AppId.Run);
    if (existing && existing.contentRendered) {
      wm.focusWindow(AppId.Run);
      const existingBody = existing.element.querySelector('.window-body') as HTMLElement | null;
      if (existingBody) {
        RUN_RESET_HOOKS.get(existingBody)?.();
      }
      return;
    }

    AUDIO_ENGINE.playClick();

    const openedWin = wm.openWindow({
      id: AppId.Run,
      appId: AppId.Run,
      binaryPath: '/bin/run.elf',
      title: 'Run',
      iconSvg: SVG_ICONS.run,
      width: 400,
      height: 185,
      x: 104,
      y: 368,
      contentRenderer: (body) => {
        applySolidSurface(body, '#ece9d8');
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';

        if (!body.querySelector('#run-dialog-input')) {
          body.innerHTML = renderRunDialogHtml();
          solidifyDomSurfaces(body);
        }
        bindRunControls(body, wm);
      }
    });
    const openedBody = openedWin.element.querySelector('.window-body') as HTMLElement | null;
    if (openedBody) {
      RUN_RESET_HOOKS.get(openedBody)?.();
    }
  }
};

if (typeof window !== 'undefined') {
  window.renderRunDialogHtml = renderRunDialogHtml;
  window.bindRunControls = bindRunControls;
}
