/**
 * HR-OS Modern File Explorer & ExFAT Volume Manager
 * =================================================
 * High-performance TypeScript file manager providing real filesystem
 * traversal, ExFAT volume telemetry, live search, breadcrumb navigation,
 * Cobalt Classic "My Computer" view, and deep integration with the .hrapp Application Container format.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  EXPLORER_DELETE_HOOKS,
  ExplorerNode,
  ShellEvent,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WindowManagerInterface,
  escapeHtml,
} from '../core/types';
import { SVG_ICONS } from '../ui/icons';
import { solidifyDomSurfaces } from '../core/surface';
import { ClipboardManager } from '../core/clipboard';
import { VFS_INSTANCE, VirtualFileSystem, isHazardousVfsSegment } from '../core/vfs';
import { HrAppInstaller, HrAppPackage, HrCompiler } from '../core/hr_sdk';
import {
  KERNEL_EXFAT_SOURCE,
  KERNEL_EXFAT_SYNCED,
  KERNEL_EXFAT_VOLUME,
  deleteKernelExfatAsync,
  hydrateExfatDirectoryFromKernel,
  mkdirKernelExfatAsync,
  readKernelExfatTextAsync,
  renameKernelExfatAsync,
  writeKernelExfatFileAsync,
} from '../core/hr_app_lifecycle';
import { VS6_SVG_ICONS } from '../core/hr_debugger_theme';
import { openFileInEditor } from './editor';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { USB_SERVICE } from '../core/usb_service';
import { THEME_MANAGER } from '../core/theme';
import { BrowserApp } from './browser';
import {
  getFileBadge,
  renderExfatGridHtml,
  renderExplorerDetailsTableHtml,
  renderExplorerHtml,
  renderMyComputerHtml,
} from './explorer_views';

export { getFileBadge, renderExplorerHtml };

const EXPLORER_NAV_HOOKS = new WeakMap<HTMLElement, (targetPath: string) => void>();

export function bindExplorerControls(body: HTMLElement, wm: WindowManagerInterface, initialPath?: string): void {
  const container = body.querySelector('.explorer-container') as HTMLElement | null;
  if (!container) return;
  if (BOUND_DOM_ELEMENTS.has(body)) {
    if (initialPath) {
      EXPLORER_NAV_HOOKS.get(body)?.(initialPath);
    }
    return;
  }
  BOUND_DOM_ELEMENTS.add(body);

  let currentPath = initialPath && initialPath.trim() ? initialPath.trim() : '/mnt/exfat';
  let history: string[] = [currentPath];
  let historyIndex = 0;
  let viewMode: 'grid' | 'details' = 'grid';
  let searchQuery = '';
  let selectedFile: ExplorerNode | null = null;

  const gridEl = body.querySelector('#ex-grid') as HTMLElement;
  const pathEl = body.querySelector('#ex-path') as HTMLElement;
  const addressInput = body.querySelector('#ex-address-input') as HTMLInputElement;
  const backBtn = body.querySelector('#ex-back') as HTMLElement;
  const forwardBtn = body.querySelector('#ex-forward') as HTMLElement;
  const upBtn = body.querySelector('#ex-up') as HTMLElement;
  const statusItemsEl = body.querySelector('#ex-status-items') as HTMLElement;
  const statusSizeEl = body.querySelector('#ex-status-size') as HTMLElement;
  const toggleGridBtn = body.querySelector('#ex-toggle-grid') as HTMLElement;
  const toggleListBtn = body.querySelector('#ex-toggle-list') as HTMLElement;
  const searchBtn = body.querySelector('#ex-search-btn') as HTMLElement;
  const searchInput = body.querySelector('#ex-search-input') as HTMLInputElement;
  const goBtn = body.querySelector('#ex-go-btn') as HTMLElement;
  const syncBtn = body.querySelector('#ex-sync-disk') as HTMLElement;
  const newFolderBtn = body.querySelector('#ex-new-folder') as HTMLElement | null;
  const newFileBtn = body.querySelector('#ex-new-file') as HTMLElement;
  const hudEl = body.querySelector('#ex-bcache-hud') as HTMLElement;
  const hrFs = window.hrOs?.fs;

  const getActiveWin = () => wm.getWindow(AppId.Explorer);

  const updateTitle = () => {
    const win = getActiveWin();
    const winEl = win ? win.element : (typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null);
    if (!winEl) return;
    const titleSpan = winEl.querySelector('.window-title > span:last-child') || winEl.querySelector('.window-title > span') || winEl.querySelector('.window-title span');
    const newTitle = currentPath === 'my-computer'
      ? 'My Computer'
      : (currentPath === '/mnt/exfat' ? 'ExFAT Disk (C:)' : (currentPath.split('/').filter(Boolean).pop() || currentPath));
    if (win) win.title = newTitle;
    if (titleSpan) titleSpan.textContent = newTitle;
    const tbTitle = win?.taskbarButton?.querySelector('span:last-child');
    if (tbTitle) tbTitle.textContent = newTitle;
  };

  const renderBreadcrumbs = (forceSyncInputs: boolean = false) => {
    const displayPath =
      currentPath === 'my-computer'
        ? 'My Computer'
        : currentPath === '/mnt/exfat'
        ? 'C:\\'
        : currentPath.startsWith('/mnt/exfat/')
        ? `C:\\${currentPath.slice('/mnt/exfat/'.length).replace(/\//g, '\\')}`
        : currentPath;
    const rawAddrVal = currentPath === 'my-computer' ? 'My Computer' : currentPath;
    const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
    if (pathEl && (forceSyncInputs || activeEl !== pathEl)) {
      if (pathEl.tagName === 'INPUT' || 'value' in pathEl) {
        (pathEl as HTMLInputElement).value = displayPath;
      }
      pathEl.textContent = displayPath;
    }
    if (addressInput && (forceSyncInputs || activeEl !== addressInput)) {
      addressInput.value = rawAddrVal;
    }
    updateTitle();
  };

  const updateCacheHud = () => {
    if (hudEl) {
      const stats = EXFAT_SERVICE.getStats();
      hudEl.innerHTML = `Cache: <b>${stats.hitRatio}%</b> (${stats.readHits}H/${stats.readMisses}M) &#8226; Dirty: <b>${stats.dirtyCount}</b>`;
    }
  };

  const resolveAppPackage = (file: ExplorerNode): HrAppPackage | null => {
    let content: string | null | undefined = file.content;
    if (!content || !content.trim().startsWith('{')) {
      const fullPath = `${currentPath === '/' ? '' : currentPath}/${file.name}`;
      content = hrFs ? hrFs.readFile(fullPath) : (EXFAT_SERVICE.readFile(fullPath) || VFS_INSTANCE.readFile(fullPath) || file.content || '');
    }
    if (content && content.trim().startsWith('{')) {
      try {
        const pkg = JSON.parse(content) as HrAppPackage;
        if (pkg && pkg.manifest) return pkg;
      } catch (err) {
        console.debug('[Explorer] Non-JSON .hrapp manifest fallback:', err);
      }
    }
    const compiled = HrCompiler.compile(content || '');
    if (compiled.success && compiled.package) return compiled.package;
    return null;
  };

  const launchAppContainer = (file: ExplorerNode) => {
    try {
      if (file.isAppContainer || file.extension === 'hrapp' || file.name?.endsWith('.hrapp')) {
        const pkg = resolveAppPackage(file);
        if (pkg) HrAppInstaller.installAndLaunch(pkg, wm, true);
      }
    } catch (e) {
      console.error('[Explorer] Error launching app container:', e);
    }
  };

  const pinAppContainer = (file: ExplorerNode) => {
    const label = file.appName || file.name;
    try {
      if (file.isAppContainer || file.extension === 'hrapp' || file.name?.endsWith('.hrapp')) {
        const pkg = resolveAppPackage(file);
        if (pkg) {
          HrAppInstaller.installAndLaunch(pkg, wm, false);
          wm.notify(`Pinned ${pkg.manifest.name} to Desktop & Start Menu`, 'success', 'File Explorer');
          return;
        }
      }
      const appGridEl = typeof document !== 'undefined' ? document.getElementById('desktop-app-grid') : null;
      const rawPinId = String(file.appId || `app-pin-${file.name.replace(/[^a-zA-Z0-9_-]/g, '_')}`).replace(/[^a-zA-Z0-9_-]/g, '_');
      const shortcutId = rawPinId.startsWith('app-') ? rawPinId : `app-${rawPinId}`;
      if (appGridEl && !appGridEl.querySelector(`[data-app-id="${shortcutId}"]`)) {
        const card = document.createElement('div');
        card.className = 'app-card desktop-icon';
        card.setAttribute('data-app-id', shortcutId);
        card.title = label;
        card.innerHTML = `<div class="app-icon-wrapper">${SVG_ICONS.editor}</div><div class="app-title">${escapeHtml(label)}</div>`;
        card.onclick = () => openFileEntry(file);
        card.ondblclick = () => openFileEntry(file);
        appGridEl.appendChild(card);
      }
      wm.notify(`Pinned ${label} to desktop`, 'success', 'File Explorer');
    } catch (err) {
      console.warn('[Explorer] Pin shortcut failed:', err);
      wm.notify(`Could not pin ${label}`, 'warning', 'File Explorer');
    }
  };

  const navigateTo = (path: string) => {
    currentPath = path.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
    if (path === 'my-computer') currentPath = 'my-computer';
    history = history.slice(0, historyIndex + 1);
    history.push(currentPath);
    historyIndex = history.length - 1;
    selectedFile = null;
    renderBreadcrumbs();
    renderView();
    if (currentPath === '/mnt/exfat' || currentPath.startsWith('/mnt/exfat/')) {
      const targetDir = currentPath;
      void hydrateExfatDirectoryFromKernel(targetDir).then(n => {
        if (currentPath === targetDir && (n > 0 || KERNEL_EXFAT_SYNCED)) {
          renderView();
        }
      });
    }
  };

  const updateInspector = (f: ExplorerNode | null) => {
    const detailsEl = body.querySelector('#ex-details-content');
    if (!detailsEl) return;
    if (!f) {
      const isMyComputer = currentPath === 'my-computer';
      const folderTitle = isMyComputer ? 'My Computer' : (currentPath === '/mnt/exfat' ? 'Local Disk (C:)' : (currentPath.split('/').pop() || '/'));
      detailsEl.innerHTML = `
        <div style="font-weight:bold;">${escapeHtml(folderTitle)}</div>
        <div style="color:#555;margin-top:2px;">${isMyComputer ? 'System Folder' : 'Local Drive'}</div>
      `;
      return;
    }
    const isApp = Boolean(f.isAppContainer || f.extension === 'hrapp' || f.name?.endsWith('.hrapp'));
    const isWasm = Boolean(f.extension === 'wasm' || f.name?.toLowerCase().endsWith('.wasm'));
    detailsEl.innerHTML = `
      <div style="font-weight:bold;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(f.name)}</div>
      <div style="color:#555;margin-top:2px;">${isApp ? 'HR App Container' : isWasm ? 'WASI Binary' : (f.type === 'dir' ? 'System Folder' : VirtualFileSystem.formatBytes(f.size))}</div>
      <div style="margin-top:6px;display:flex;gap:4px;flex-wrap:wrap;">
        <button class="ex-act-open" style="font-size:9.5px;padding:2px 5px;cursor:pointer;background:#ece9d8;border:1px solid #7f9db9;font-weight:bold;color:#003399;">${isWasm ? 'Run (CLI)' : 'Open'}</button>
        ${isWasm ? `<button class="ex-act-ide" style="font-size:9.5px;padding:2px 5px;cursor:pointer;background:#ece9d8;border:1px solid #7f9db9;color:#003c74;">Inspect</button>` : ''}
        ${isApp ? `
          <button class="ex-act-launch" style="font-size:9.5px;padding:2px 4px;cursor:pointer;">Launch</button>
          <button class="ex-act-pin" style="font-size:9.5px;padding:2px 4px;cursor:pointer;">Pin</button>
        ` : (f.type !== 'dir' ? `<button class="ex-act-pin" style="font-size:9.5px;padding:2px 4px;cursor:pointer;">Pin</button>` : '')}
        ${f.type !== 'dir' ? `<button class="ex-act-usb" style="font-size:9.5px;padding:2px 4px;cursor:pointer;background:#dbeafe;border:1px solid #0284c7;color:#0369a1;font-weight:bold;">To USB (E:)</button>` : ''}
        <button class="ex-act-rename" title="Rename item" style="display:inline-flex;align-items:center;gap:2px;font-size:9.5px;padding:2px 5px;cursor:pointer;background:#ece9d8;border:1px solid #7f9db9;color:#334155;">${VS6_SVG_ICONS.renameEdit}<span>Ren</span></button>
        <button class="ex-act-delete" title="Delete item" style="display:inline-flex;align-items:center;gap:2px;font-size:9.5px;padding:2px 5px;cursor:pointer;background:#ece9d8;border:1px solid #7f9db9;color:#be185d;">${VS6_SVG_ICONS.trashDel}<span>Del</span></button>
      </div>
    `;
    const openBtn = detailsEl.querySelector('.ex-act-open') as HTMLElement | null;
    if (openBtn) openBtn.onclick = () => openFileEntry(f);
    const ideBtn = detailsEl.querySelector('.ex-act-ide') as HTMLElement | null;
    if (ideBtn) {
      ideBtn.onclick = () => {
        const fullPath = `${currentPath === '/' ? '' : currentPath}/${f.name}`;
        openFileInEditor(wm, fullPath, '');
      };
    }
    const launchBtn = detailsEl.querySelector('.ex-act-launch') as HTMLElement | null;
    if (launchBtn) launchBtn.onclick = () => launchAppContainer(f);
    const pinBtn = detailsEl.querySelector('.ex-act-pin') as HTMLElement | null;
    if (pinBtn) pinBtn.onclick = () => pinAppContainer(f);
    const usbBtn = detailsEl.querySelector('.ex-act-usb') as HTMLElement | null;
    if (usbBtn) {
      usbBtn.onclick = () => {
        const fullPath = `${currentPath === '/' ? '' : currentPath}/${f.name}`;
        const content = (hrFs ? hrFs.readFile(fullPath) : null) || EXFAT_SERVICE.readFile(fullPath) || VFS_INSTANCE.readFile(fullPath) || f.content || '';
        const res = USB_SERVICE.writeFileToUsb(f.name, String(content));
        wm.notify(`Saved ${f.name} to USB Stick (${res.path}, CBW #${res.cbwTag})`, 'success', 'File Explorer');
        updateCacheHud();
      };
    }
    const renBtn = detailsEl.querySelector('.ex-act-rename') as HTMLElement | null;
    if (renBtn) {
      renBtn.onclick = () => {
        const parentDir = currentPath;
        const oldPath = `${parentDir === '/' ? '' : parentDir}/${f.name}`.replace('//', '/');
        const dotIdx = f.name.lastIndexOf('.');
        const suggested =
          f.type !== 'dir' && dotIdx > 0
            ? `${f.name.slice(0, dotIdx)}_ren${f.name.slice(dotIdx)}`
            : `${f.name}_ren`;
        const nextName =
          typeof window !== 'undefined' && typeof window.prompt === 'function'
            ? (window.prompt(`Rename "${f.name}" to:`, f.name) || '').trim()
            : suggested;
        if (
          !nextName ||
          nextName === f.name ||
          nextName === '.' ||
          nextName === '..' ||
          nextName.includes('/') ||
          isHazardousVfsSegment(nextName)
        ) {
          return;
        }
        const newPath = `${parentDir === '/' ? '' : parentDir}/${nextName}`.replace('//', '/');
        const applyLocalRename = (): void => {
          const moved = VFS_INSTANCE.moveNode(oldPath, newPath);
          if (!moved.ok) {
            wm.notify(`Rename failed (${moved.reason || 'error'})`, 'warning', 'File Explorer');
            return;
          }
          if (currentPath === parentDir && body.isConnected) {
            selectedFile = null;
            renderView();
          }
          wm.notify(`Renamed ${f.name} -> ${nextName}`, 'success', 'File Explorer');
        };
        if (oldPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
          void renameKernelExfatAsync(oldPath, newPath).then(res => {
            if (res.ok) applyLocalRename();
            else wm.notify(`Rename failed (${res.reason || 'error'})`, 'warning', 'File Explorer');
          });
        } else {
          applyLocalRename();
        }
      };
    }
    const delBtn = detailsEl.querySelector('.ex-act-delete') as HTMLElement | null;
    if (delBtn) {
      delBtn.onclick = () => {
        const parentDir = currentPath;
        const fullPath = `${parentDir === '/' ? '' : parentDir}/${f.name}`.replace('//', '/');
        const applyLocalDel = (): void => {
          if (hrFs) hrFs.deleteFile(fullPath);
          EXFAT_SERVICE.deleteFile(fullPath);
          VFS_INSTANCE.removeNode(fullPath);
          if (currentPath === parentDir && body.isConnected) {
            selectedFile = null;
            renderView();
          }
          wm.notify(`Deleted ${f.name}`, 'info', 'File Explorer');
        };
        if (fullPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
          void deleteKernelExfatAsync(fullPath).then(res => {
            if (res.ok || res.reason === 'not_found') applyLocalDel();
            else wm.notify(`Delete blocked: ${res.reason || 'error'}`, 'warning', 'File Explorer');
          });
        } else {
          const node = VFS_INSTANCE.resolvePath(fullPath);
          if (node && node.type === 'dir' && Object.keys(node.children).length > 0) {
            wm.notify('Delete blocked: directory not empty', 'warning', 'File Explorer');
            return;
          }
          applyLocalDel();
        }
      };
    }
  };

  const openFileEntry = (file: ExplorerNode) => {
    const fullPath = `${currentPath === '/' ? '' : currentPath}/${file.name}`;
    if (file.type === 'dir') {
      navigateTo(fullPath);
      return;
    }
    if (file.isAppContainer || file.extension === 'hrapp' || file.name?.endsWith('.hrapp')) {
      launchAppContainer(file);
      return;
    }
    const ext = (file.extension || file.name?.split('.').pop() || '').toLowerCase();
    const appsRegistry: AppDefinition[] = (typeof window !== 'undefined' && Array.isArray(window.APPS)) ? window.APPS : [];
    if (ext === 'elf' || ext === 'bin' || currentPath === '/bin') {
      const baseName = (file.name || '').toLowerCase().replace(/\.(elf|bin|exe)$/i, '');
      const binApp = appsRegistry.find(a =>
        a.binaryPath === fullPath ||
        a.id.toLowerCase().replace(/^app-/, '') === baseName ||
        (a.cliAliases && a.cliAliases.some(al => al.toLowerCase().replace(/\.(elf|bin|exe)$/i, '') === baseName))
      );
      if (binApp) {
        binApp.launch(wm, [fullPath]);
        return;
      }
    }
    if (ext === 'html' || ext === 'htm') {
      BrowserApp.launch(wm, [`file://${fullPath}`]);
      return;
    }
    if (ext === 'wasm') {
      const termApp = appsRegistry.find(a => a.id === AppId.Terminal);
      if (termApp) {
        termApp.launch(wm, [`wasm "${fullPath}"`]);
      } else {
        openFileInEditor(wm, fullPath, '');
      }
      return;
    }
    const extApp = appsRegistry.find(a => a.id !== AppId.Editor && a.fileExtensions && a.fileExtensions.includes(ext));
    if (extApp) {
      extApp.launch(wm, [fullPath]);
      return;
    }
    const fileContent = hrFs ? hrFs.readFile(fullPath) : (EXFAT_SERVICE.readFile(fullPath) || VFS_INSTANCE.readFile(fullPath) || file.content || '');
    if (!fileContent && fullPath.startsWith('/mnt/exfat/')) {
      void readKernelExfatTextAsync(fullPath).then(kernTxt => {
        openFileInEditor(wm, fullPath, kernTxt || '');
      });
      return;
    }
    openFileInEditor(wm, fullPath, fileContent || '');
  };

  const renderView = () => {
    if (!gridEl) return;
    updateCacheHud();

    if (currentPath === 'my-computer') {
      renderBreadcrumbs();
      gridEl.innerHTML = renderMyComputerHtml();
      const driveCards = gridEl.querySelectorAll('.explorer-drive-card');
      const vol = VFS_INSTANCE.getVolumeMetrics();
      const freeBytes = KERNEL_EXFAT_VOLUME
        ? KERNEL_EXFAT_VOLUME.free_bytes
        : Math.max(0, vol.totalBytes - vol.usedBytes);
      const usedBytes = KERNEL_EXFAT_VOLUME
        ? Math.max(0, KERNEL_EXFAT_VOLUME.total_bytes - KERNEL_EXFAT_VOLUME.free_bytes)
        : vol.usedBytes;
      if (statusItemsEl) statusItemsEl.textContent = `${driveCards.length} objects`;
      if (statusSizeEl) statusSizeEl.textContent = `Free Space: ${VirtualFileSystem.formatBytes(freeBytes)} (${VirtualFileSystem.formatBytes(usedBytes)} used on C:)`;
      updateInspector(null);

      driveCards.forEach(card => {
        const handler = () => {
          const dir = card.getAttribute('data-dir');
          if (dir && currentPath !== dir) navigateTo(dir);
        };
        (card as HTMLElement).onmousedown = handler;
        (card as HTMLElement).onclick = handler;
        (card as HTMLElement).ondblclick = handler;
      });
      return;
    }

    renderBreadcrumbs();
    updateInspector(null);
    let files: ExplorerNode[] = hrFs ? hrFs.listDirectory(currentPath) : VFS_INSTANCE.listDirectory(currentPath);

    if (searchQuery.trim().length > 0) {
      const q = searchQuery.toLowerCase();
      files = files.filter((f: ExplorerNode) => f.name.toLowerCase().includes(q));
    }

    if (statusItemsEl) statusItemsEl.textContent = `${files.length} objects`;
    if (statusSizeEl) {
      const totalBytes = files.reduce((acc: number, f: ExplorerNode) => acc + (f.size || 0), 0);
      const volFree = KERNEL_EXFAT_VOLUME ? ` • ${VirtualFileSystem.formatBytes(KERNEL_EXFAT_VOLUME.free_bytes)} free` : '';
      const backendTag =
        KERNEL_EXFAT_SYNCED && KERNEL_EXFAT_SOURCE === 'el0_exfat_drv'
          ? ` • EL0t ExFAT${volFree}`
          : KERNEL_EXFAT_SYNCED
          ? ' • Kernel ExFAT'
          : ' • VFS';
      statusSizeEl.textContent = `Total Size: ${VirtualFileSystem.formatBytes(totalBytes)}${backendTag}`;
    }

    const viewLabelEl = body.querySelector('#ex-view-label') as HTMLElement | null;
    if (viewLabelEl) viewLabelEl.textContent = viewMode === 'grid' ? 'Details' : 'Icons';
    if (viewMode === 'grid') {
      const existingCards = gridEl.querySelectorAll('.file-card[data-file-name]');
      const alreadyRendered =
        existingCards.length === files.length &&
        files.every((f: ExplorerNode, idx: number) => {
          const card = existingCards[idx];
          return (
            card?.getAttribute('data-file-name') === f.name &&
            card?.getAttribute('data-file-type') === (f.type === 'dir' ? 'dir' : 'file') &&
            card?.getAttribute('data-file-size') === String(Number(f.size) || 0)
          );
        });
      if (!alreadyRendered) {
        gridEl.innerHTML = renderExfatGridHtml(files);
        solidifyDomSurfaces(gridEl);
      }
    } else {
      gridEl.innerHTML = renderExplorerDetailsTableHtml(files);
      solidifyDomSurfaces(gridEl);
    }

    const scrollHost =
      (gridEl.querySelector('.file-grid') as HTMLElement | null) ||
      (gridEl.querySelector('.ex-details-scroll') as HTMLElement | null) ||
      gridEl;
    const scrollUpEl = gridEl.querySelector('.ex-scroll-up') as HTMLElement | null;
    const scrollDnEl = gridEl.querySelector('.ex-scroll-dn') as HTMLElement | null;
    const scrollTrackEl = gridEl.querySelector('.ex-scroll-track') as HTMLElement | null;
    const scrollThumbEl = gridEl.querySelector('.ex-scroll-thumb') as HTMLElement | null;
    const syncExScrollThumb = () => {
      if (!scrollThumbEl) return;
      const maxS = Math.max(1, scrollHost.scrollHeight - scrollHost.clientHeight);
      const thumbH = parseFloat(scrollThumbEl.style.height || '30') || 30;
      const pctTop = Math.min(100 - thumbH, Math.max(0, Math.round((scrollHost.scrollTop / maxS) * (100 - thumbH))));
      scrollThumbEl.style.position = 'relative';
      scrollThumbEl.style.top = `${pctTop}%`;
    };
    scrollHost.onscroll = syncExScrollThumb;
    if (scrollUpEl) {
      scrollUpEl.onclick = () => { scrollHost.scrollTop = Math.max(0, scrollHost.scrollTop - 160); syncExScrollThumb(); };
    }
    if (scrollDnEl) {
      scrollDnEl.onclick = () => { scrollHost.scrollTop = scrollHost.scrollTop + 160; syncExScrollThumb(); };
    }
    if (scrollTrackEl) {
      scrollTrackEl.onclick = (ev: MouseEvent) => {
        if (ev.target === scrollThumbEl) return;
        const rect = scrollTrackEl.getBoundingClientRect();
        if (rect.height <= 0) return;
        const ratio = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
        scrollHost.scrollTop = Math.round(ratio * Math.max(0, scrollHost.scrollHeight - scrollHost.clientHeight));
        syncExScrollThumb();
      };
    }

    const fileItems = gridEl.querySelectorAll('.file-card, .file-row');
    fileItems.forEach(card => {
      const name = card.getAttribute('data-file-name');
      const file = files.find((f: ExplorerNode) => f.name === name);
      if (!file) return;

      (card as HTMLElement).onclick = (e: MouseEvent) => {
        if (e && typeof e.detail === 'number' && e.detail >= 2) return;
        if (selectedFile && selectedFile.name === file.name) {
          openFileEntry(file);
          return;
        }
        fileItems.forEach(c => {
          (c as HTMLElement).style.background = 'transparent';
          (c as HTMLElement).style.border = 'none';
          const fnEl = (c as HTMLElement).querySelector('.file-name') as HTMLElement | null;
          if (fnEl) {
            fnEl.style.color = '#000000';
            fnEl.style.fontWeight = 'normal';
          }
          const fmEl = (c as HTMLElement).querySelector('.file-meta') as HTMLElement | null;
          if (fmEl) fmEl.style.color = '#666666';
        });
        (card as HTMLElement).style.background = '#e0f2fe';
        (card as HTMLElement).style.border = '1px solid #0284c7';
        const selFnEl = (card as HTMLElement).querySelector('.file-name') as HTMLElement | null;
        if (selFnEl) {
          selFnEl.style.color = '#003399';
          selFnEl.style.fontWeight = 'bold';
        }
        const selFmEl = (card as HTMLElement).querySelector('.file-meta') as HTMLElement | null;
        if (selFmEl) selFmEl.style.color = '#0369a1';
        selectedFile = file;
        updateInspector(file);
      };

      (card as HTMLElement).ondblclick = () => {
        openFileEntry(file);
      };
    });
  };

  const bindToolbarAction = (el: HTMLElement | null, action: () => void) => {
    if (!el) return;
    let handledByMouseDown = false;
    el.onmousedown = () => {
      handledByMouseDown = true;
      action();
    };
    el.onclick = () => {
      if (handledByMouseDown) {
        handledByMouseDown = false;
        return;
      }
      action();
    };
  };

  const hydrateIfExfat = (dir: string): void => {
    if (dir === '/mnt/exfat' || dir.startsWith('/mnt/exfat/')) {
      void hydrateExfatDirectoryFromKernel(dir).then(n => {
        if (currentPath === dir && body.isConnected && (n > 0 || KERNEL_EXFAT_SYNCED)) {
          renderView();
        }
      });
    }
  };

  const resolveExplorerInputPath = (raw: string): string => {
    const val = raw.trim();
    if (val.toLowerCase() === 'my computer') return 'my-computer';
    if (/^c:(?:[\\/].*)?$/i.test(val)) {
      const suffix = val.slice(2).replace(/\\/g, '/').replace(/^\/+/, '');
      return suffix ? `/mnt/exfat/${suffix}` : '/mnt/exfat';
    }
    return val;
  };

  bindToolbarAction(backBtn, () => {
    if (historyIndex > 0) {
      historyIndex--;
      currentPath = history[historyIndex];
      selectedFile = null;
      renderBreadcrumbs();
      renderView();
      hydrateIfExfat(currentPath);
    }
  });

  bindToolbarAction(forwardBtn, () => {
    if (historyIndex < history.length - 1) {
      historyIndex++;
      currentPath = history[historyIndex];
      selectedFile = null;
      renderBreadcrumbs();
      renderView();
      hydrateIfExfat(currentPath);
    }
  });

  bindToolbarAction(upBtn, () => {
    if (currentPath === 'my-computer') return;
    if (currentPath === '/' || currentPath === '/mnt/exfat') {
      navigateTo('my-computer');
    } else {
      const parent = currentPath.substring(0, currentPath.lastIndexOf('/')) || '/';
      navigateTo(parent);
    }
  });

  bindToolbarAction(toggleGridBtn, () => {
    viewMode = viewMode === 'grid' ? 'details' : 'grid';
    renderView();
  });
  if (toggleListBtn) {
    toggleListBtn.onclick = () => {
      viewMode = 'details';
      renderView();
    };
  }

  if (searchBtn && searchInput) {
    searchBtn.onclick = () => {
      const isVisible = searchInput.style.display !== 'none';
      searchInput.style.display = isVisible ? 'none' : 'block';
    };
  }

  const foldersBtn = body.querySelector('#ex-folders-btn') as HTMLElement | null;
  const sidebarEl = body.querySelector('.explorer-sidebar') as HTMLElement | null;
  if (foldersBtn && sidebarEl) {
    foldersBtn.onclick = () => {
      const isHidden = sidebarEl.style.display === 'none';
      sidebarEl.style.display = isHidden ? 'flex' : 'none';
    };
  }

  body.querySelectorAll('.window-menubar .menubar-item').forEach(item => {
    (item as HTMLElement).onclick = () => {
      const label = (item.textContent || '').trim().toLowerCase();
      if (label === 'file') {
        if (newFileBtn) newFileBtn.click();
      } else if (label === 'edit') {
        const targetStr = selectedFile ? `${currentPath}/${selectedFile.name}`.replace('//', '/') : currentPath;
        ClipboardManager.setText(targetStr);
        wm.notify(`Copied path to clipboard: ${targetStr}`, 'info', 'File Explorer');
      } else if (label === 'view') {
        if (toggleGridBtn) toggleGridBtn.click();
      } else if (label === 'favorites') {
        navigateTo('/home');
      } else if (label === 'tools') {
        if (syncBtn) syncBtn.click();
      } else if (label === 'help') {
        window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Help } }));
      }
    };
  });

  if (searchInput) {
    searchInput.oninput = () => {
      searchQuery = searchInput.value;
      renderView();
    };
  }

  if (pathEl && addressInput) {
    pathEl.onclick = () => {
      pathEl.style.display = 'none';
      addressInput.style.display = 'block';
    };
    addressInput.onblur = () => {
      addressInput.style.display = 'none';
      pathEl.style.display = 'block';
    };
    addressInput.onkeydown = (e: KeyboardEvent) => {
      if (e.key === 'Enter') {
        const val = addressInput.value.trim();
        if (val) {
          addressInput.style.display = 'none';
          if (typeof addressInput.blur === 'function') addressInput.blur();
          pathEl.style.display = 'block';
          navigateTo(resolveExplorerInputPath(val));
          renderBreadcrumbs(true);
        }
      } else if (e.key === 'Escape') {
        addressInput.style.display = 'none';
        pathEl.style.display = 'block';
      }
    };
  }

  if (goBtn && addressInput) {
    goBtn.onclick = () => {
      const val = addressInput.value.trim() || pathEl?.textContent?.trim() || '';
      if (val) {
        navigateTo(resolveExplorerInputPath(val));
      }
    };
  }

  const refreshBtn = body.querySelector('#ex-refresh') as HTMLElement | null;
  if (refreshBtn) {
    refreshBtn.onclick = () => {
      renderView();
      hydrateIfExfat(currentPath);
      updateCacheHud();
      wm.notify(`Refreshed ${currentPath}`, 'info', 'File Explorer');
    };
  }

  bindToolbarAction(syncBtn, () => {
    if (hrFs) hrFs.sync();
    else EXFAT_SERVICE.sync();
    hydrateIfExfat(currentPath);
    updateCacheHud();
    wm.notify('ExFAT block buffer cache synchronized to disk', 'success', 'File Explorer');
  });

  bindToolbarAction(newFolderBtn, () => {
    const startedInMyComputer = currentPath === 'my-computer';
    const baseDir = startedInMyComputer ? '/mnt/exfat' : currentPath;
    const existing = new Set(VFS_INSTANCE.listDirectory(baseDir).map(e => e.name));
    let idx = 1;
    let folderName = 'new_folder';
    while (existing.has(folderName)) {
      idx += 1;
      folderName = `new_folder_${idx}`;
    }
    const targetPath = `${baseDir === '/' ? '' : baseDir}/${folderName}`.replace('//', '/');
    if (!VFS_INSTANCE.mkdir(targetPath)) {
      wm.notify(`Could not create folder ${folderName}`, 'warning', 'File Explorer');
      return;
    }
    if (targetPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
      if (!startedInMyComputer) renderView();
      void mkdirKernelExfatAsync(targetPath).then(ok => {
        if (!ok) {
          VFS_INSTANCE.removeNode(targetPath);
          wm.notify(`ExFAT mkdir failed for ${folderName}`, 'warning', 'File Explorer');
        } else {
          wm.notify(`Created folder ${folderName} (ExFAT)`, 'success', 'File Explorer');
        }
        if (startedInMyComputer && body.isConnected) navigateTo('/mnt/exfat');
        else if (currentPath === baseDir && body.isConnected) renderView();
      });
    } else {
      wm.notify(`Created folder ${folderName}`, 'info', 'File Explorer');
      if (startedInMyComputer) navigateTo('/mnt/exfat');
      else renderView();
    }
  });

  bindToolbarAction(newFileBtn, () => {
    const startedInMyComputer = currentPath === 'my-computer';
    const baseDir = startedInMyComputer ? '/mnt/exfat' : currentPath;
    const defaultName = `new_file_${Date.now() % 1000}.txt`;
    const targetPath = `${baseDir === '/' ? '' : baseDir}/${defaultName}`.replace('//', '/');
    const now = new Date();
    const shortStamp = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')} ${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
    const initialContent = `// Created by HR-OS File Explorer (${shortStamp})\n`;
    if (hrFs) {
      hrFs.writeFile(targetPath, initialContent);
    } else {
      EXFAT_SERVICE.writeFile(targetPath, initialContent);
      VFS_INSTANCE.writeFile(targetPath, initialContent);
    }
    if (targetPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
      if (!startedInMyComputer) renderView();
      void writeKernelExfatFileAsync(targetPath, initialContent).then(ok => {
        if (!ok) {
          EXFAT_SERVICE.deleteFile(targetPath);
          VFS_INSTANCE.removeNode(targetPath);
          wm.notify(`ExFAT write failed for ${defaultName}`, 'warning', 'File Explorer');
        } else {
          wm.notify(`Created ${defaultName} (ExFAT)`, 'success', 'File Explorer');
        }
        if (startedInMyComputer && body.isConnected) navigateTo('/mnt/exfat');
        else if (currentPath === baseDir && body.isConnected) renderView();
      });
    } else {
      wm.notify(`Created ${defaultName}`, 'info', 'File Explorer');
      if (startedInMyComputer) navigateTo('/mnt/exfat');
      else renderView();
    }
  });

  body.querySelectorAll('.sidebar-task-item').forEach(item => {
    bindToolbarAction(item as HTMLElement, () => {
      const dir = item.getAttribute('data-dir');
      const act = item.getAttribute('data-action');
      if (dir) {
        navigateTo(dir);
      } else if (act === 'sysinfo') {
        window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Diagnostics } }));
      } else if (act === 'addremove') {
        window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Programs } }));
      } else if (act === 'settings') {
        window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.DisplayProps } }));
      }
    });
  });

  const exSplitter = body.querySelector('#ex-sidebar-splitter') as HTMLElement | null;
  if (exSplitter && sidebarEl && typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    exSplitter.onmousedown = (e: MouseEvent) => {
      if (typeof e.button === 'number' && e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      const startX = e.clientX;
      const startW = sidebarEl.offsetWidth || parseInt(sidebarEl.style.width || '186', 10) || 186;
      if (typeof document !== 'undefined' && document.body?.style) document.body.style.cursor = 'ew-resize';
      const onMove = (mv: MouseEvent): void => {
        const nextW = Math.max(116, Math.min(300, startW + (mv.clientX - startX)));
        sidebarEl.style.width = `${nextW}px`;
        sidebarEl.style.flex = `0 0 ${nextW}px`;
      };
      const onUp = (): void => {
        if (typeof document !== 'undefined' && document.body?.style) document.body.style.cursor = '';
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
  }

  const deleteSelectedFile = () => {
    if (!selectedFile || currentPath === 'my-computer') return;
    const parentDir = currentPath;
    const fullPath = `${parentDir === '/' ? '' : parentDir}/${selectedFile.name}`.replace('//', '/');
    const delName = selectedFile.name;
    const applyDel = (): void => {
      if (hrFs && typeof hrFs.deleteFile === 'function') hrFs.deleteFile(fullPath);
      EXFAT_SERVICE.deleteFile(fullPath);
      VFS_INSTANCE.removeNode(fullPath);
      if (currentPath === parentDir && body.isConnected) {
        selectedFile = null;
        renderView();
      }
      updateCacheHud();
      wm.notify(`Deleted ${delName}`, 'info', 'File Explorer');
    };
    if (fullPath.startsWith('/mnt/exfat/') && KERNEL_EXFAT_SYNCED) {
      void deleteKernelExfatAsync(fullPath).then(res => {
        if (res.ok || res.reason === 'not_found') applyDel();
        else wm.notify(`Delete blocked: ${res.reason || 'error'}`, 'warning', 'File Explorer');
      });
    } else {
      const node = VFS_INSTANCE.resolvePath(fullPath);
      if (node && node.type === 'dir' && Object.keys(node.children).length > 0) {
        wm.notify('Delete blocked: directory not empty', 'warning', 'File Explorer');
        return;
      }
      applyDel();
    }
  };
  EXPLORER_DELETE_HOOKS.set(container, deleteSelectedFile);

  const handleExplorerKeyDown = (e: KeyboardEvent) => {
    const activeWin = wm.getActiveWindow();
    if (!activeWin || activeWin.id !== AppId.Explorer) return;
    const target = e.target as HTMLElement | null;
    if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) return;

    if (e.key === 'Delete' && selectedFile) {
      e.preventDefault();
      deleteSelectedFile();
    } else if (e.key === 'Backspace' || (e.altKey && e.key === 'ArrowLeft')) {
      e.preventDefault();
      if (backBtn) backBtn.click();
    } else if (e.altKey && e.key === 'ArrowRight') {
      e.preventDefault();
      if (forwardBtn) forwardBtn.click();
    } else if (e.altKey && (e.key === 'ArrowUp' || e.key === 'u' || e.key === 'U')) {
      e.preventDefault();
      e.stopPropagation();
      if (upBtn) upBtn.click();
    } else if (e.ctrlKey && (e.key === 'g' || e.key === 'G' || e.key === 'd' || e.key === 'D')) {
      e.preventDefault();
      if (toggleGridBtn) toggleGridBtn.click();
    } else if (e.key === 'F5' && !e.altKey) {
      e.preventDefault();
      renderView();
      hydrateIfExfat(currentPath);
    } else if (e.ctrlKey && (e.key === 'n' || e.key === 'N')) {
      e.preventDefault();
      if (newFileBtn) newFileBtn.click();
    } else if (e.ctrlKey && (e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      if (syncBtn) syncBtn.click();
    }
  };
  window.addEventListener('keydown', handleExplorerKeyDown, true);

  const winFrame =
    wm.getWindow(AppId.Explorer)?.element ||
    (typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null);
  if (winFrame) {
    WINDOW_CLOSE_HOOKS.set(winFrame, () => {
      window.removeEventListener('keydown', handleExplorerKeyDown, true);
      BOUND_DOM_ELEMENTS.delete(body);
      EXPLORER_NAV_HOOKS.delete(body);
    });
  }
  EXPLORER_NAV_HOOKS.set(body, (targetPath: string) => {
    const clean = targetPath.trim();
    if (clean && clean !== currentPath) navigateTo(clean);
  });

  renderBreadcrumbs();
  renderView();
  hydrateIfExfat(currentPath);
}

export const ExplorerApp: AppDefinition = {
  id: AppId.Explorer,
  name: 'File Explorer',
  subtitle: 'ExFAT & App Packages',
  category: 'System',
  binaryPath: '/bin/explorer.elf',
  iconSvg: SVG_ICONS.xpComputer || SVG_ICONS.xpTabComputer,
  windowIconSvg: SVG_ICONS.explorer,
  iconBg: '#3b82f6',
  iconGlow: '#888888',
  defaultWidth: 612,
  defaultHeight: 452,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: 'File Explorer (C:)',
  startMenuBold: true,
  desktopShortcut: true,
  desktopShortcutLabel: 'My Computer',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #245edb; border: 2px solid #ffffff; border-bottom: 4px solid #d4d0c8;"><span style="color:#ffffff;font-family:DejaVu Sans,sans-serif;font-size:10px;font-weight:bold;">PC</span><span style="display:none;">${SVG_ICONS.explorer}</span></div>`,
  cliAliases: ['explorer', 'explorer.elf', 'files'],
  hotkeys: ['F1', 'f1', '1', 'Digit1', 'Numpad1'],
  ctrlAltShortcut: 'e',
  renderStaticHtml: () => renderExplorerHtml(),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) => bindExplorerControls(bodyEl, wm),
  launch: (wm: WindowManagerInterface, args?: string[]) => {
    const requestedPath = args && args.length > 0 && args[0] ? args[0].trim() : undefined;
    const isCobalt = THEME_MANAGER.getTheme().startsWith('cobalt-');
    const existing = wm.getWindow(AppId.Explorer);
    if (existing && existing.contentRendered) {
      if (existing.isMinimized) {
        existing.isMinimized = false;
        existing.element.style.display = 'flex';
        existing.element.style.visibility = 'visible';
        existing.element.style.left = `${existing.x}px`;
        existing.element.style.top = `${existing.y}px`;
        existing.taskbarButton?.classList.remove('minimized');
      }
      wm.focusWindow(AppId.Explorer);
      const body = existing.element.querySelector('.window-body') as HTMLElement | null;
      if (body) bindExplorerControls(body, wm, requestedPath);
      return;
    }

    wm.openWindow({
      id: AppId.Explorer,
      appId: AppId.Explorer,
      binaryPath: '/bin/explorer.elf',
      title: isCobalt ? 'ExFAT Disk (C:)' : 'File Explorer — ExFAT Volume & VFS Storage',
      iconSvg: isCobalt ? SVG_ICONS.xpDriveC : SVG_ICONS.explorer,
      iconBg: '#3b82f6',
      width: 612,
      height: 452,
      x: 174,
      y: 12,
      contentRenderer: (body) => {
        if (!body.querySelector('.explorer-container')) {
          body.innerHTML = renderExplorerHtml();
          solidifyDomSurfaces(body);
        }
        bindExplorerControls(body, wm, requestedPath);
      }
    });
  }
};

if (typeof window !== 'undefined') {
  window.renderExplorerHtml = renderExplorerHtml;
  window.bindExplorerControls = bindExplorerControls;
}
