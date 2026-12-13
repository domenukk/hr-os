/**
 * HR-Code 6.0 IDE — ExFAT / VFS Open & Save As Disk Dialog
 * ========================================================
 * Extracted from `editor_menus.ts` to keep every module well below 1,200 lines.
 * Supports nested `EL0t` ExFAT folder traversal, folder creation with rollback,
 * delete with explicit inline error status, and SVG-first Cobalt Classic chrome.
 */

import { EXFAT_SERVICE } from '../core/exfat_service';
import {
  deleteKernelExfatAsync,
  hydrateExfatDirectoryFromKernel,
  isKernelExfatMounted,
  mkdirKernelExfatAsync,
} from '../core/hr_app_lifecycle';
import { VS6_SVG_ICONS } from '../core/hr_debugger';
import { escapeHtmlFast } from '../core/hr_syntax';
import { applySolidSurface, solidifyDomSurfaces } from '../core/surface';
import { VFS_INSTANCE, isHazardousVfsSegment } from '../core/vfs';
import { SVG_ICONS } from '../ui/icons';

const HIDDEN_DIALOG_BINARY_NAMES: ReadonlySet<string> = new Set([
  'servo',
  'desktop_shell.html',
  'hr_frontend.wasm',
  'DejaVuSans.ttf',
  'DejaVuSansMono.ttf',
  'DejaVuSerif.ttf',
  'Symbola.ttf',
]);

function resolveInitialDialogDir(currentPath: string): string {
  const clean = String(currentPath || '').trim().replace(/\/+/g, '/').replace(/\/$/, '');
  const slash = clean.lastIndexOf('/');
  if (slash > 0) {
    const parent = clean.slice(0, slash);
    const parentNode = VFS_INSTANCE.resolvePath(parent);
    if (parentNode && parentNode.type === 'dir') return parent;
  }
  if (clean.startsWith('/mnt/usb/')) return '/mnt/usb';
  if (clean.startsWith('/home/')) return '/home';
  if (clean.startsWith('/apps/')) return '/apps';
  return '/mnt/exfat';
}

export function openEditorDiskDialog(opts: {
  body: HTMLElement;
  mode: 'open' | 'save';
  currentPath: string;
  onOpenPath: (path: string) => void;
  onSavePath: (path: string) => void;
  onDeletedPath?: (path: string) => void;
}): void {
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') return;
  opts.body.querySelector('#ed-disk-dialog')?.remove();
  const container = (opts.body.querySelector('.editor-container') as HTMLElement | null) || opts.body;
  const initDir = resolveInitialDialogDir(opts.currentPath);
  let activeDir = initDir;
  let lastSelectedDirPath = '';

  const dialog = document.createElement('div');
  dialog.id = 'ed-disk-dialog';
  dialog.style.cssText =
    'position:absolute;left:50%;top:44px;transform:translateX(-50%);width:390px;max-width:calc(100% - 20px);' +
    'background-color:#ece9d8;border:2px solid #0054e3;z-index:120;display:flex;flex-direction:column;' +
    'font-family:DejaVu Sans,sans-serif;font-size:10.5px;color:#000000;box-sizing:border-box;';
  applySolidSurface(dialog, '#ece9d8');
  const titleText = opts.mode === 'open' ? 'Open File from HR-OS Disk' : 'Save File As';
  const actionLabel = opts.mode === 'open' ? 'Open' : 'Save';
  dialog.innerHTML =
    `<div style="background-color:#0054e3;color:#ffffff;font-weight:bold;padding:3px 7px;display:flex;justify-content:space-between;align-items:center;">` +
    `<span>${titleText}</span>` +
    `<button id="ed-dlg-close" type="button" title="Close" aria-label="Close" style="display:inline-flex;align-items:center;justify-content:center;background-color:#e04328;color:#ffffff;border:1px solid #ffffff;width:17px;height:16px;padding:0;cursor:pointer;">${VS6_SVG_ICONS.closeXWhite}</button>` +
    `</div>` +
    `<div style="display:flex;gap:3px;padding:4px 6px;border-bottom:1px solid #aca899;">` +
    `<button type="button" class="ed-dlg-dir" data-dir="/mnt/exfat" style="background-color:#d4d0c8;border:1px solid #7f9db9;padding:1px 6px;font-size:9.5px;cursor:pointer;">C:\\ ExFAT</button>` +
    `<button type="button" class="ed-dlg-dir" data-dir="/mnt/usb" style="background-color:#d4d0c8;border:1px solid #7f9db9;padding:1px 6px;font-size:9.5px;cursor:pointer;">E:\\ USB</button>` +
    `<button type="button" class="ed-dlg-dir" data-dir="/home" style="background-color:#d4d0c8;border:1px solid #7f9db9;padding:1px 6px;font-size:9.5px;cursor:pointer;">Home</button>` +
    `<button type="button" class="ed-dlg-dir" data-dir="/apps" style="background-color:#d4d0c8;border:1px solid #7f9db9;padding:1px 6px;font-size:9.5px;cursor:pointer;">Apps</button>` +
    `</div>` +
    `<div style="display:flex;align-items:center;gap:4px;padding:3px 6px 0 6px;font-size:9.5px;">` +
    `<button id="ed-dlg-up" type="button" title="Go to parent folder" aria-label="Up" style="display:inline-flex;align-items:center;gap:2px;background-color:#d4d0c8;color:#334155;border:1px solid #7f9db9;font-size:9.5px;padding:1px 5px;cursor:pointer;">${VS6_SVG_ICONS.folderUp}<span>Up</span></button>` +
    `<span id="ed-dlg-cwd" style="flex:1;font-family:DejaVu Sans Mono,monospace;color:#003c74;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtmlFast(initDir)}</span>` +
    `<button id="ed-dlg-mkdir" type="button" title="Create subfolder on ExFAT / VFS" aria-label="New Folder" style="display:inline-flex;align-items:center;gap:2px;background-color:#eef4fc;color:#003c74;border:1px solid #7f9db9;font-size:9.5px;padding:1px 5px;cursor:pointer;font-weight:bold;">${VS6_SVG_ICONS.folderPlus}<span>Folder</span></button>` +
    `</div>` +
    `<div id="ed-dlg-list" style="height:156px;overflow-y:auto;background-color:#ffffff;margin:4px 6px;border:1px solid #7f9db9;padding:2px;"></div>` +
    `<div id="ed-dlg-status" style="display:none;padding:0 7px 3px 7px;font-size:9.5px;color:#991b1b;"></div>` +
    `<div style="display:flex;gap:4px;padding:0 6px 6px 6px;align-items:center;">` +
    `<input id="ed-dlg-path" type="text" value="${escapeHtmlFast(opts.currentPath)}" style="flex:1;background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-family:DejaVu Sans Mono,monospace;font-size:10px;padding:2px 5px;" />` +
    `<button id="ed-dlg-del" type="button" title="Delete selected file or empty folder from disk" aria-label="Delete" style="display:inline-flex;align-items:center;justify-content:center;background-color:#fee2e2;color:#991b1b;border:1px solid #dc2626;width:22px;height:20px;padding:0;cursor:pointer;">${VS6_SVG_ICONS.trashDel}</button>` +
    `<button id="ed-dlg-ok" type="button" style="background-color:#0054e3;color:#ffffff;border:1px solid #003c74;font-size:10px;font-weight:bold;padding:2px 10px;cursor:pointer;">${actionLabel}</button>` +
    `</div>`;

  const listEl = dialog.querySelector('#ed-dlg-list') as HTMLElement | null;
  const cwdEl = dialog.querySelector('#ed-dlg-cwd') as HTMLElement | null;
  const statusEl = dialog.querySelector('#ed-dlg-status') as HTMLElement | null;
  const pathInput = dialog.querySelector('#ed-dlg-path') as HTMLInputElement | null;
  if (!listEl || !pathInput) return;

  const showStatus = (msg: string, isError: boolean = true): void => {
    if (!statusEl) return;
    if (!msg) {
      statusEl.style.display = 'none';
      statusEl.textContent = '';
      return;
    }
    statusEl.style.display = 'block';
    statusEl.style.color = isError ? '#991b1b' : '#15803d';
    statusEl.textContent = msg;
  };

  const submitDialog = (): void => {
    const raw = (pathInput.value || '').trim();
    if (!raw) return;
    const norm = raw.startsWith('/') ? raw : `${activeDir === '/' ? '' : activeDir}/${raw}`;
    const node = VFS_INSTANCE.resolvePath(norm);
    if (opts.mode === 'open' && node && node.type === 'dir') {
      renderDir(norm);
      return;
    }
    closeDialog();
    if (opts.mode === 'open') opts.onOpenPath(norm);
    else opts.onSavePath(norm);
  };

  const renderDir = (dir: string, skipHydrate: boolean = false): void => {
    activeDir = dir || '/';
    lastSelectedDirPath = '';
    if (cwdEl) {
      cwdEl.textContent =
        activeDir === '/mnt/exfat'
          ? 'C:\\'
          : activeDir.startsWith('/mnt/exfat/')
            ? `C:\\${activeDir.slice('/mnt/exfat/'.length).replace(/\//g, '\\')}`
            : activeDir;
    }
    if (!skipHydrate && (activeDir === '/mnt/exfat' || activeDir.startsWith('/mnt/exfat/'))) {
      const targetDir = activeDir;
      void hydrateExfatDirectoryFromKernel(targetDir).then(n => {
        if ((n > 0 || isKernelExfatMounted()) && activeDir === targetDir && dialog.isConnected) {
          renderDir(targetDir, true);
        }
      });
    }
    dialog.querySelectorAll('.ed-dlg-dir').forEach(b => {
      const btn = b as HTMLElement;
      const rootDir = btn.getAttribute('data-dir') || '';
      const act = activeDir === rootDir || activeDir.startsWith(`${rootDir}/`);
      applySolidSurface(btn, act ? '#ffffff' : '#d4d0c8');
      btn.style.fontWeight = act ? 'bold' : 'normal';
    });
    const extRank = (name: string): number => {
      const low = name.toLowerCase();
      if (low.endsWith('.frm')) return 0;
      if (low.endsWith('.hr')) return 1;
      if (low.endsWith('.hrapp')) return 2;
      if (low.endsWith('.wasm')) return 3;
      return 4;
    };
    const rawItems = VFS_INSTANCE.listDirectory(activeDir).filter(
      e =>
        (e.type === 'dir' || e.type === 'file') &&
        !HIDDEN_DIALOG_BINARY_NAMES.has(e.name) &&
        !e.name.startsWith('.')
    );
    const dirs = rawItems.filter(e => e.type === 'dir').sort((a, b) => a.name.localeCompare(b.name));
    const files = rawItems
      .filter(e => e.type === 'file')
      .sort((a, b) => extRank(a.name) - extRank(b.name) || a.name.localeCompare(b.name));
    const entries = [...dirs, ...files];
    if (entries.length === 0) {
      listEl.innerHTML = '<div style="padding:8px;color:#64748b;">(Folder is empty)</div>';
      return;
    }
    const base = activeDir === '/' ? '' : activeDir;
    listEl.innerHTML = entries
      .map(e => {
        const full = `${base}/${e.name}`;
        const isDir = e.type === 'dir';
        const low = e.name.toLowerCase();
        const icon = isDir
          ? SVG_ICONS.xpTbFolders
          : low.endsWith('.frm')
            ? VS6_SVG_ICONS.viewForm
            : low.endsWith('.hr')
              ? VS6_SVG_ICONS.viewCode
              : SVG_ICONS.xpRecentDocs;
        const label = escapeHtmlFast(e.name);
        const meta = isDir ? 'Folder' : `${e.size} B`;
        const col = isDir ? '#003c74' : '#0f172a';
        return `<div class="ed-dlg-row" data-path="${escapeHtmlFast(full)}" data-kind="${e.type}" style="display:flex;justify-content:space-between;align-items:center;padding:3px 6px;line-height:1.45;cursor:pointer;border-bottom:1px solid #f1f5f9;color:${col};font-weight:${isDir ? 'bold' : 'normal'};font-family:DejaVu Sans Mono,monospace;font-size:10px;"><span style="display:inline-flex;align-items:center;gap:5px;min-width:0;padding:1px 0;white-space:nowrap;">${icon}<span>${label}</span></span><span style="color:#64748b;font-size:9px;font-variant-numeric:tabular-nums;flex-shrink:0;">${meta}</span></div>`;
      })
      .join('');
    listEl.querySelectorAll('.ed-dlg-row').forEach(r => {
      const row = r as HTMLElement;
      const p = row.getAttribute('data-path') || '';
      const isDir = row.getAttribute('data-kind') === 'dir';
      row.onclick = () => {
        showStatus('');
        if (isDir && lastSelectedDirPath === p) {
          renderDir(p);
          return;
        }
        lastSelectedDirPath = isDir ? p : '';
        pathInput.value = p;
        listEl.querySelectorAll('.ed-dlg-row').forEach(o => {
          const el = o as HTMLElement;
          const sel = el === row;
          applySolidSurface(el, sel ? '#316ac5' : '#ffffff');
          el.style.color = sel
            ? '#ffffff'
            : el.getAttribute('data-kind') === 'dir'
              ? '#003c74'
              : '#0f172a';
        });
      };
      row.ondblclick = () => {
        showStatus('');
        if (isDir) {
          renderDir(p);
          return;
        }
        pathInput.value = p;
        submitDialog();
      };
    });
  };

  dialog.querySelectorAll('.ed-dlg-dir').forEach(b => {
    (b as HTMLElement).onclick = () => {
      showStatus('');
      const d = b.getAttribute('data-dir') || '/mnt/exfat';
      const curBase = (pathInput.value || '').split('/').pop() || 'untitled.hr';
      if (opts.mode === 'save') pathInput.value = `${d}/${curBase}`;
      renderDir(d);
    };
  });

  const upBtn = dialog.querySelector('#ed-dlg-up') as HTMLElement | null;
  if (upBtn) {
    upBtn.onclick = () => {
      showStatus('');
      if (activeDir === '/' || !activeDir.includes('/')) {
        renderDir('/');
        return;
      }
      const parent = activeDir.slice(0, activeDir.lastIndexOf('/')) || '/';
      renderDir(parent);
    };
  }

  const mkdirBtn = dialog.querySelector('#ed-dlg-mkdir') as HTMLElement | null;
  if (mkdirBtn) {
    mkdirBtn.onclick = () => {
      showStatus('');
      const rawTyped = (pathInput.value || '').trim();
      const typedLeaf = rawTyped.includes('/') ? rawTyped.split('/').pop() || '' : rawTyped;
      const isSafeNewName =
        /^[A-Za-z0-9_-]{1,32}$/.test(typedLeaf) &&
        !typedLeaf.includes('.') &&
        !isHazardousVfsSegment(typedLeaf);
      const existing = new Set(VFS_INSTANCE.listDirectory(activeDir).map(e => e.name));
      let folderName = isSafeNewName ? typedLeaf : 'folder_1';
      let idx = 1;
      while (existing.has(folderName)) {
        idx += 1;
        folderName = `folder_${idx}`;
      }
      const targetParent = activeDir;
      const base = targetParent === '/' ? '' : targetParent;
      const newDirPath = `${base}/${folderName}`;
      if (!VFS_INSTANCE.mkdir(newDirPath)) {
        showStatus(`Could not create folder "${folderName}"`);
        return;
      }
      renderDir(targetParent, true);
      if (newDirPath.startsWith('/mnt/exfat/') && isKernelExfatMounted()) {
        void mkdirKernelExfatAsync(newDirPath).then(ok => {
          if (!ok) {
            VFS_INSTANCE.removeNode(newDirPath);
            if (dialog.isConnected) {
              showStatus(`ExFAT mkdir failed for "${folderName}"`);
              if (activeDir === targetParent) renderDir(targetParent, true);
            }
          }
        });
      }
    };
  }

  const closeDialog = (): void => {
    if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
      document.removeEventListener('keydown', onDialogEsc, true);
    }
    dialog.remove();
  };
  const onDialogEsc = (ev: KeyboardEvent): void => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      closeDialog();
    }
  };
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('keydown', onDialogEsc, true);
  }
  const closeBtn = dialog.querySelector('#ed-dlg-close') as HTMLElement | null;
  if (closeBtn) closeBtn.onclick = closeDialog;
  const okBtn = dialog.querySelector('#ed-dlg-ok') as HTMLElement | null;
  if (okBtn) okBtn.onclick = submitDialog;

  const delBtn = dialog.querySelector('#ed-dlg-del') as HTMLElement | null;
  if (delBtn) {
    delBtn.onclick = () => {
      showStatus('');
      const target = (pathInput.value || '').trim();
      if (!target.startsWith('/') || target === '/') {
        showStatus('Select a file or empty folder to delete.');
        return;
      }
      const targetParent = activeDir;
      const doLocalDel = (): void => {
        const hrFs = typeof window !== 'undefined' ? window.hrOs?.fs : undefined;
        if (hrFs && typeof hrFs.deleteFile === 'function') hrFs.deleteFile(target);
        EXFAT_SERVICE.deleteFile(target);
        VFS_INSTANCE.removeNode(target);
        opts.onDeletedPath?.(target);
        if (dialog.isConnected && activeDir === targetParent) renderDir(targetParent, true);
      };
      if (target.startsWith('/mnt/exfat/') && isKernelExfatMounted()) {
        void deleteKernelExfatAsync(target).then(r => {
          if (r.ok || r.reason === 'not_found') {
            doLocalDel();
          } else if (dialog.isConnected) {
            showStatus(`Delete failed: ${r.reason || 'error'}`);
          }
        });
      } else {
        const existingNode = VFS_INSTANCE.resolvePath(target);
        if (existingNode && existingNode.type === 'dir' && Object.keys(existingNode.children).length > 0) {
          showStatus('Delete failed: directory not empty');
          return;
        }
        doLocalDel();
      }
    };
  }

  pathInput.onkeydown = (ev: KeyboardEvent) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      submitDialog();
    } else if (ev.key === 'Escape') {
      ev.preventDefault();
      closeDialog();
    }
  };
  container.appendChild(dialog);
  solidifyDomSurfaces(dialog);
  renderDir(activeDir);
}
