/**
 * HR-OS Add or Remove Programs (Package & Permission Manager)
 * ===========================================================
 * Real Control Panel application for inspecting, launching, editing, importing,
 * and uninstalling `.hrapp` applications with live desktop & Start Menu sync.
 */

import {
  AppDefinition,
  AppId,
  ShellEvent,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WindowManagerInterface,
  escapeHtml,
} from '../core/types';
import { applySolidSurface, isStandardRgbBrowser } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { VFS_INSTANCE } from '../core/vfs';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { HrAppInstaller, HrAppPackage } from '../core/hr_sdk';
import {
  InstalledAppRecord,
  confirmAndUninstallApp,
  listInstalledPackages,
} from '../core/hr_app_lifecycle';
import { openFileInEditor } from './editor';

enum ProgramFilterMode {
  All = 'all',
  User = 'user',
  BuiltIn = 'builtin',
}

function formatByteCount(bytes: number): string {
  if (bytes <= 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function collectInstallableHrappPaths(): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  for (const dir of ['/mnt/usb', '/mnt/exfat', '/apps', '/shared']) {
    for (const node of VFS_INSTANCE.listDirectory(dir)) {
      if (node.type !== 'file' || !node.name.endsWith('.hrapp')) continue;
      const full = `${dir}/${node.name}`;
      if (seen.has(full)) continue;
      seen.add(full);
      found.push(full);
    }
  }
  return found;
}

export function renderProgramsManagerShellHtml(): string {
  return `
    <div id="pm-root" style="display:flex;flex-direction:column;height:100%;width:100%;background-color:#ece9d8;font-family:'DejaVu Sans',sans-serif;font-size:11px;color:#0f172a;box-sizing:border-box;">
      <div id="pm-banner" style="background-color:#00339b;color:#ffffff;padding:8px 12px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #00236e;flex-shrink:0;">
        <div>
          <div style="font-size:13px;font-weight:bold;">Add or Remove Programs</div>
          <div style="font-size:10px;color:#dbeafe;">Install, inspect permissions, edit source, or uninstall .hrapp packages</div>
        </div>
        <div style="display:flex;gap:6px;align-items:center;">
          <button type="button" id="pm-install-vfs-btn" style="background-color:#16a34a;color:#ffffff;border:1px solid #14532d;padding:3px 9px;font-size:10.5px;font-weight:bold;cursor:pointer;">+ Install .hrapp</button>
          <input type="file" id="pm-file-input" accept=".hrapp,.json" style="display:none;" />
          <button type="button" id="pm-refresh-btn" style="background-color:#ece9d8;color:#0f172a;border:1px solid #7f9db9;padding:3px 8px;font-size:10.5px;cursor:pointer;">Refresh</button>
        </div>
      </div>

      <div id="pm-toolbar" style="background-color:#ece9d8;border-bottom:1px solid #aca899;padding:5px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-shrink:0;">
        <div style="display:flex;gap:4px;">
          <button type="button" class="pm-filter-btn" data-filter="all" style="padding:2px 8px;font-size:10px;cursor:pointer;border:1px solid #245edb;background-color:#316ac5;color:#ffffff;font-weight:bold;">All</button>
          <button type="button" class="pm-filter-btn" data-filter="user" style="padding:2px 8px;font-size:10px;cursor:pointer;border:1px solid #7f9db9;background-color:#ffffff;color:#0f172a;">Installed (.hrapp)</button>
          <button type="button" class="pm-filter-btn" data-filter="builtin" style="padding:2px 8px;font-size:10px;cursor:pointer;border:1px solid #7f9db9;background-color:#ffffff;color:#0f172a;">Built-in OS</button>
        </div>
        <input type="text" id="pm-search" placeholder="Filter applications..." style="width:170px;height:21px;border:1px solid #7f9db9;background-color:#ffffff;color:#0f172a;padding:0 6px;font-size:10.5px;box-sizing:border-box;" />
      </div>

      <div id="pm-vfs-drawer" style="display:none;background-color:#fefce8;border-bottom:1px solid #ca8a04;padding:6px 10px;flex-shrink:0;">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px;">
          <span style="font-size:10px;font-weight:bold;color:#854d0e;">Select a .hrapp package from HR-OS storage:</span>
          <div style="display:flex;gap:4px;">
            <button type="button" id="pm-browse-host-btn" style="font-size:9.5px;padding:1px 6px;background-color:#ffffff;border:1px solid #ca8a04;color:#0f172a;cursor:pointer;">From Host Disk...</button>
            <button type="button" id="pm-vfs-close-btn" style="font-size:9.5px;padding:1px 6px;background-color:#ece9d8;border:1px solid #7f9db9;color:#0f172a;cursor:pointer;">Close</button>
          </div>
        </div>
        <div id="pm-vfs-list" style="display:flex;flex-wrap:wrap;gap:4px;"></div>
      </div>

      <div id="pm-list" style="flex:1;overflow-y:auto;background-color:#ffffff;margin:6px;border:1px solid #7f9db9;box-sizing:border-box;"></div>

      <div id="pm-footer" style="height:22px;background-color:#ece9d8;border-top:1px solid #aca899;padding:0 10px;display:flex;align-items:center;justify-content:space-between;font-size:10px;color:#334155;flex-shrink:0;">
        <span id="pm-summary">Loading...</span>
        <span>Desktop &amp; Start Menu icons sync automatically</span>
      </div>
    </div>
  `;
}

export function bindProgramsManagerControls(body: HTMLElement, wm: WindowManagerInterface): void {
  const banner = body.querySelector('#pm-banner') as HTMLElement | null;
  const toolbar = body.querySelector('#pm-toolbar') as HTMLElement | null;
  const listEl = body.querySelector('#pm-list') as HTMLElement | null;
  const footerEl = body.querySelector('#pm-footer') as HTMLElement | null;
  const summaryEl = body.querySelector('#pm-summary') as HTMLElement | null;
  const searchInput = body.querySelector('#pm-search') as HTMLInputElement | null;
  const installBtn = body.querySelector('#pm-install-vfs-btn') as HTMLElement | null;
  const refreshBtn = body.querySelector('#pm-refresh-btn') as HTMLElement | null;
  const fileInput = body.querySelector('#pm-file-input') as HTMLInputElement | null;
  const vfsDrawer = body.querySelector('#pm-vfs-drawer') as HTMLElement | null;
  const vfsList = body.querySelector('#pm-vfs-list') as HTMLElement | null;
  const vfsClose = body.querySelector('#pm-vfs-close-btn') as HTMLElement | null;
  const browseHostBtn = body.querySelector('#pm-browse-host-btn') as HTMLElement | null;
  if (banner) applySolidSurface(banner, '#00339b');
  if (toolbar) applySolidSurface(toolbar, '#ece9d8');
  if (listEl) applySolidSurface(listEl, '#ffffff');
  if (footerEl) applySolidSurface(footerEl, '#ece9d8');
  if (vfsDrawer) applySolidSurface(vfsDrawer, '#fefce8');
  if (installBtn) applySolidSurface(installBtn, '#16a34a');

  let filterMode: ProgramFilterMode = ProgramFilterMode.All;
  let query = '';

  const installFromJsonString = (rawText: string, label: string): void => {
    try {
      const pkg = JSON.parse(rawText) as HrAppPackage;
      if (!pkg?.manifest?.id) {
        wm.notify(`Invalid .hrapp package (${label}): missing manifest.id`, 'error', 'Add or Remove Programs');
        return;
      }
      HrAppInstaller.installAndLaunch(pkg, wm, true);
      if (vfsDrawer) vfsDrawer.style.display = 'none';
      renderList();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      wm.notify(`Install failed (${label}): ${msg}`, 'error', 'Add or Remove Programs');
    }
  };

  const renderVfsDrawer = (): void => {
    if (!vfsList) return;
    const paths = collectInstallableHrappPaths();
    vfsList.innerHTML = '';
    if (paths.length === 0) {
      vfsList.innerHTML = '<span style="font-size:10px;color:#64748b;">No .hrapp files found in /mnt/usb, /mnt/exfat, /apps, or /shared.</span>';
      return;
    }
    for (const p of paths) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.setAttribute('data-install-path', p);
      btn.textContent = p;
      btn.style.cssText =
        'font-family:DejaVu Sans Mono,monospace;font-size:9.5px;padding:2px 6px;background-color:#ffffff;' +
        'border:1px solid #245edb;color:#0f2b5b;cursor:pointer;';
      applySolidSurface(btn, '#ffffff');
      btn.onclick = () => {
        const raw = EXFAT_SERVICE.readFile(p) ?? VFS_INSTANCE.readFile(p);
        if (raw === null || raw === undefined) {
          wm.notify(`Could not read ${p}`, 'error', 'Add or Remove Programs');
          return;
        }
        const text = typeof raw === 'string' ? raw : new TextDecoder().decode(raw);
        installFromJsonString(text, p);
      };
      vfsList.appendChild(btn);
    }
  };

  const updateFilterButtons = (): void => {
    body.querySelectorAll('.pm-filter-btn').forEach(node => {
      const btn = node as HTMLElement;
      const active = btn.getAttribute('data-filter') === filterMode;
      const bg = active ? '#316ac5' : '#ffffff';
      applySolidSurface(btn, bg);
      btn.style.color = active ? '#ffffff' : '#0f172a';
      btn.style.borderColor = active ? '#245edb' : '#7f9db9';
      btn.style.fontWeight = active ? 'bold' : 'normal';
    });
  };

  const renderRow = (rec: InstalledAppRecord): HTMLElement => {
    const row = document.createElement('div');
    row.className = 'pm-app-row';
    row.setAttribute('data-pm-app-id', rec.id);
    row.style.cssText =
      'display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 10px;' +
      'border-bottom:1px solid #e2e8f0;background-color:#ffffff;box-sizing:border-box;';
    applySolidSurface(row, '#ffffff');

    const badgeText = rec.isBuiltIn ? 'Built-in' : '.hrapp';
    const badgeBg = rec.isBuiltIn ? '#e2e8f0' : '#dcfce7';
    const badgeFg = rec.isBuiltIn ? '#334155' : '#166534';
    const runDot = rec.isRunning
      ? '<span style="font-size:9px;color:#15803d;font-weight:bold;margin-left:6px;">● Running</span>'
      : '';
    const pinsText = [
      rec.desktopPinned ? 'Desktop' : '',
      rec.startMenuPinned ? 'Start' : '',
    ]
      .filter(Boolean)
      .join(' + ');
    const permsHtml =
      rec.permissions.length > 0
        ? `<div style="margin-top:2px;display:flex;flex-wrap:wrap;gap:3px;">${rec.permissions
            .map(
              p =>
                `<span style="font-size:8.5px;background-color:#eef4fc;color:#1d4ed8;border:1px solid #bfdbfe;padding:0 4px;">${escapeHtml(p)}</span>`
            )
            .join('')}</div>`
        : '';

    const left = document.createElement('div');
    left.style.cssText = 'display:flex;align-items:center;gap:8px;min-width:0;flex:1;';
    left.innerHTML =
      `<div style="width:26px;height:26px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${rec.iconSvg}</div>` +
      `<div style="min-width:0;">` +
        `<div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">` +
          `<span style="font-weight:bold;color:#0f172a;">${escapeHtml(rec.name)}</span>` +
          `<span style="font-size:9px;background-color:${badgeBg};color:${badgeFg};padding:0 5px;font-weight:bold;">${badgeText}</span>` +
          `<span style="font-size:9px;color:#64748b;">v${escapeHtml(rec.version)}</span>` +
          runDot +
        `</div>` +
        `<div style="font-size:9.5px;color:#475569;">${escapeHtml(rec.id)} • ${escapeHtml(rec.category)}${pinsText ? ` • ${pinsText}` : ''}${rec.wasmBytes > 0 ? ` • WASM ${formatByteCount(rec.wasmBytes)}` : ''}${rec.packageBytes > 0 ? ` • Pkg ${formatByteCount(rec.packageBytes)}` : ''}</div>` +
        permsHtml +
      `</div>`;

    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;align-items:center;gap:4px;flex-shrink:0;';

    const launchBtn = document.createElement('button');
    launchBtn.type = 'button';
    launchBtn.textContent = 'Launch';
    launchBtn.style.cssText =
      'padding:2px 7px;font-size:10px;background-color:#ece9d8;border:1px solid #7f9db9;color:#0f172a;cursor:pointer;';
    applySolidSurface(launchBtn, '#ece9d8');
    launchBtn.onclick = () => {
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: rec.id } }));
      setTimeout(renderList, 120);
    };
    actions.appendChild(launchBtn);

    if (rec.sourcePath) {
      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.textContent = 'Edit';
      editBtn.style.cssText =
        'padding:2px 7px;font-size:10px;background-color:#dbeafe;border:1px solid #245edb;color:#0f2b5b;cursor:pointer;';
      applySolidSurface(editBtn, '#dbeafe');
      editBtn.onclick = () => {
        const src = VFS_INSTANCE.readFile(rec.sourcePath || '');
        if (typeof src === 'string') openFileInEditor(wm, rec.sourcePath || '', src);
      };
      actions.appendChild(editBtn);
    }

    if (!rec.isBuiltIn) {
      const unBtn = document.createElement('button');
      unBtn.type = 'button';
      unBtn.className = 'pm-uninstall-btn';
      unBtn.setAttribute('data-uninstall-id', rec.id);
      unBtn.textContent = 'Uninstall';
      unBtn.style.cssText =
        'padding:2px 7px;font-size:10px;background-color:#fee2e2;border:1px solid #dc2626;color:#991b1b;font-weight:bold;cursor:pointer;';
      applySolidSurface(unBtn, '#fee2e2');
      unBtn.onclick = () => {
        confirmAndUninstallApp(rec.id, rec.name, wm, {
          purgeData: true,
          onCompleted: () => renderList(),
        });
      };
      actions.appendChild(unBtn);
    }

    row.appendChild(left);
    row.appendChild(actions);
    return row;
  };

  const renderList = (): void => {
    if (!listEl) return;
    const all = listInstalledPackages(wm);
    const needle = query.trim().toLowerCase();
    const filtered = all
      .filter(rec => {
        if (filterMode === ProgramFilterMode.User && rec.isBuiltIn) return false;
        if (filterMode === ProgramFilterMode.BuiltIn && !rec.isBuiltIn) return false;
        if (!needle) return true;
        return (
          rec.name.toLowerCase().includes(needle) ||
          rec.id.toLowerCase().includes(needle) ||
          rec.category.toLowerCase().includes(needle)
        );
      })
      .sort((a, b) => Number(a.isBuiltIn) - Number(b.isBuiltIn) || a.name.localeCompare(b.name));
    listEl.innerHTML = '';
    if (filtered.length === 0) {
      listEl.innerHTML =
        '<div style="padding:20px;text-align:center;color:#64748b;">No matching applications. Install a .hrapp package or deploy one from HR-Code 6.0.</div>';
    } else {
      for (const rec of filtered) {
        listEl.appendChild(renderRow(rec));
      }
    }
    const userCount = all.filter(r => !r.isBuiltIn).length;
    const runCount = all.filter(r => r.isRunning).length;
    const totalWasm = all.reduce((sum, r) => sum + r.wasmBytes, 0);
    if (summaryEl) {
      summaryEl.textContent =
        `${all.length} total (${userCount} installed .hrapp, ${all.length - userCount} built-in) • ${runCount} running` +
        (totalWasm > 0 ? ` • ${formatByteCount(totalWasm)} WASM` : '');
    }
  };

  body.querySelectorAll('.pm-filter-btn').forEach(node => {
    (node as HTMLElement).onclick = () => {
      const f = node.getAttribute('data-filter');
      if (f === ProgramFilterMode.User || f === ProgramFilterMode.BuiltIn || f === ProgramFilterMode.All) {
        filterMode = f;
        updateFilterButtons();
        renderList();
      }
    };
  });
  if (searchInput) {
    searchInput.oninput = () => {
      query = searchInput.value || '';
      renderList();
    };
  }
  if (refreshBtn) refreshBtn.onclick = renderList;
  if (installBtn) {
    installBtn.onclick = () => {
      if (vfsDrawer) {
        const opening = vfsDrawer.style.display === 'none';
        vfsDrawer.style.display = opening ? 'block' : 'none';
        if (opening) renderVfsDrawer();
      }
    };
  }
  if (vfsClose && vfsDrawer) {
    vfsClose.onclick = () => {
      vfsDrawer.style.display = 'none';
    };
  }
  if (browseHostBtn && fileInput) {
    if (!isStandardRgbBrowser()) browseHostBtn.style.display = 'none';
    browseHostBtn.onclick = () => fileInput.click();
    fileInput.onchange = () => {
      const f = fileInput.files && fileInput.files[0];
      if (!f || typeof f.text !== 'function') return;
      void f.text().then(txt => installFromJsonString(txt, f.name));
      fileInput.value = '';
    };
  }

  const onAppsChanged = (): void => renderList();
  window.addEventListener(ShellEvent.AppsChanged, onAppsChanged);
  const winEl = body.closest('.window-frame') as HTMLElement | null;
  if (winEl) {
    WINDOW_CLOSE_HOOKS.set(winEl, () => {
      window.removeEventListener(ShellEvent.AppsChanged, onAppsChanged);
    });
  }

  updateFilterButtons();
  renderList();
}

export const ProgramsManagerApp: AppDefinition = {
  id: AppId.Programs,
  name: 'Add or Remove Programs',
  subtitle: 'Package & Permission Manager',
  category: 'System',
  binaryPath: '/bin/programs.elf',
  iconSvg: SVG_ICONS.xpTaskAddRemove || SVG_ICONS.bolt,
  windowIconSvg: SVG_ICONS.xpTaskAddRemove || SVG_ICONS.bolt,
  iconBg: 'transparent',
  defaultWidth: 560,
  defaultHeight: 400,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: 'Add / Remove Apps',
  desktopShortcut: false,
  cliAliases: ['programs', 'pkgmgr', 'addremove', 'apps'],
  renderStaticHtml: () => renderProgramsManagerShellHtml(),
  bindControls: (_winEl, bodyEl, wm) => bindProgramsManagerControls(bodyEl, wm),
  launch: (wm: WindowManagerInterface) => {
    wm.openWindow({
      id: AppId.Programs,
      appId: AppId.Programs,
      binaryPath: '/bin/programs.elf',
      title: 'Add or Remove Programs',
      iconSvg: SVG_ICONS.xpTaskAddRemove || SVG_ICONS.bolt,
      iconBg: 'transparent',
      width: 560,
      height: 400,
      x: 112,
      y: 44,
      contentRenderer: bodyEl => {
        applySolidSurface(bodyEl, '#ece9d8');
        bodyEl.innerHTML = renderProgramsManagerShellHtml();
        bindProgramsManagerControls(bodyEl, wm);
      },
    });
  },
};
