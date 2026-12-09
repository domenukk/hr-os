/**
 * HR-OS File Explorer — Static Views, Drive Cards & File Grid Renderers
 * =====================================================================
 * Pure HTML renderers and file badge helpers for HR-OS File Explorer.
 */

import { ExplorerNode } from '../core/types';
import { SVG_ICONS } from '../ui/icons';
import { VFS_INSTANCE, VirtualFileSystem } from '../core/vfs';
import { VS6_SVG_ICONS } from '../core/hr_debugger';
import { escapeHtmlFast } from '../core/hr_syntax';

export const EX_SYNC_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="13" height="13" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="7" cy="7" r="4.6" fill="none" stroke="#16a34a" stroke-width="1.8"/><rect x="8.5" y="1.5" width="4.5" height="4.5" fill="#ece9d8"/><polygon points="12.2,1.8 12.2,6.2 7.8,6.2" fill="#16a34a"/></svg>`;
export const EX_CHEVRON_UP_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="9" height="9" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polyline points="2,6.5 5,3.5 8,6.5" fill="none" stroke="#215dc6" stroke-width="1.5"/></svg>`;
const EX_CHEVRON_UP_WHITE_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="9" height="9" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polyline points="2,6.5 5,3.5 8,6.5" fill="none" stroke="#ffffff" stroke-width="1.5"/></svg>`;

export function getFileBadge(name: string, isDir: boolean, isApp: boolean): string {
  if (isDir) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpFolder}</div>`;
  }
  const lower = name.toLowerCase();
  if (isApp || lower.endsWith('.hrapp')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.editor}</div>`;
  }
  if (lower.endsWith('.html') || lower.endsWith('.htm')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpFileHtml}</div>`;
  }
  if (lower.endsWith('.wasm')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpFileWasm}</div>`;
  }
  if (lower.endsWith('.hr') || lower.endsWith('.ts') || lower.endsWith('.rs') || lower.endsWith('.js')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpFileCode}</div>`;
  }
  if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.jpeg') || lower.endsWith('.bmp')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpPaint}</div>`;
  }
  if (lower.endsWith('.ttf') || lower.endsWith('.otf')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpFont}</div>`;
  }
  if (lower === 'servo' || lower.endsWith('.elf') || lower.endsWith('.bin')) {
    return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpDriveC}</div>`;
  }
  return `<div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpRecentDocs}</div>`;
}

export function formatExplorerFilename(rawName: string): string {
  if (rawName.length <= 14) return rawName;
  const dotIdx = rawName.lastIndexOf('.');
  if (dotIdx > 0 && dotIdx < rawName.length - 1) {
    const stem = rawName.slice(0, dotIdx);
    const ext = rawName.slice(dotIdx);
    if (ext.length <= 6 && stem.length > 6) {
      const headLen = Math.max(4, 10 - ext.length);
      return `${stem.slice(0, headLen)}\u2026${stem.slice(-4)}${ext}`;
    }
  }
  return `${rawName.slice(0, 8)}\u2026${rawName.slice(-4)}`;
}

export function renderMyComputerHtml(): string {
  return `
    <div class="ex-my-computer-scroll" style="display:flex;flex-direction:column;height:100%;overflow-y:auto;overflow-x:hidden;padding:8px 12px 6px 14px;box-sizing:border-box;background-color:#ffffff;position:relative;">
      <div class="explorer-category" style="margin-bottom:10px;">
        <div class="explorer-cat-title" style="color:#000000;font-weight:bold;font-size:11px;border-bottom:1px solid #709cd2;padding-bottom:2px;margin-bottom:8px;">
          Files Stored on This Computer
        </div>
        <div class="file-card explorer-drive-card" data-dir="/home" style="display:flex;flex-direction:row;justify-content:flex-start;align-items:center;width:auto;text-align:left;gap:10px;cursor:pointer;padding:2px 4px;border-radius:0;">
          <div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.xpFolder}</div>
          <div style="font-size:11px;color:#000000;font-weight:normal;line-height:1.2;">Shared Documents</div>
        </div>
      </div>

      <div class="explorer-category" style="margin-bottom:10px;">
        <div class="explorer-cat-title" style="color:#000000;font-weight:bold;font-size:11px;border-bottom:1px solid #709cd2;padding-bottom:2px;margin-bottom:8px;">
          Hard Disk Drives
        </div>
        <div class="file-card explorer-drive-card" data-dir="/mnt/exfat" style="display:flex;flex-direction:row;justify-content:flex-start;align-items:center;width:auto;text-align:left;gap:10px;cursor:pointer;padding:2px 4px;border-radius:0;">
          <div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.xpDriveC}</div>
          <div style="font-size:11px;color:#000000;font-weight:normal;">Local Disk (C:)</div>
        </div>
      </div>

      <div class="explorer-category">
        <div class="explorer-cat-title" style="color:#000000;font-weight:bold;font-size:11px;border-bottom:1px solid #709cd2;padding-bottom:2px;margin-bottom:8px;">
          Devices with Removable Storage
        </div>
        <div style="display:flex;flex-direction:column;gap:8px;">
          <div class="file-card explorer-drive-card" data-dir="/mnt/usb" style="display:flex;flex-direction:row;justify-content:flex-start;align-items:center;width:auto;text-align:left;gap:10px;cursor:pointer;padding:2px 4px;border-radius:0;">
            <div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;flex-shrink:0;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="28" height="28"><rect x="4" y="9" width="17" height="14" rx="2.5" fill="#0284c7" stroke="#075985" stroke-width="1.4"/><rect x="21" y="11.5" width="7" height="9" rx="1" fill="#cbd5e1" stroke="#475569" stroke-width="1.2"/><rect x="23.5" y="13.5" width="2.2" height="1.8" fill="#1e293b"/><rect x="23.5" y="16.7" width="2.2" height="1.8" fill="#1e293b"/><circle cx="10.5" cy="16" r="2.2" fill="#e0f2fe"/><line x1="12.7" y1="16" x2="18" y2="16" stroke="#e0f2fe" stroke-width="1.4" stroke-linecap="round"/></svg></div>
            <div style="font-size:11px;color:#000000;font-weight:normal;">USB Flash Drive (E:)</div>
          </div>
          <div class="file-card explorer-drive-card" data-dir="/bin" style="display:flex;flex-direction:row;justify-content:flex-start;align-items:center;width:auto;text-align:left;gap:10px;cursor:pointer;padding:2px 4px;border-radius:0;">
            <div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;flex-shrink:0;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="28" height="28"><rect x="4" y="4" width="24" height="24" rx="2" fill="#2563eb" stroke="#1e3a8a" stroke-width="1.5"/><rect x="9" y="4" width="14" height="9" fill="#e2e8f0" stroke="#64748b" stroke-width="1"/><rect x="17" y="6" width="3.5" height="5" fill="#1e293b"/><rect x="8" y="16" width="16" height="11" fill="#ffffff" stroke="#94a3b8" stroke-width="1"/><line x1="11" y1="20" x2="21" y2="20" stroke="#3b82f6" stroke-width="1.5"/><line x1="11" y1="23.5" x2="18" y2="23.5" stroke="#94a3b8" stroke-width="1.2"/></svg></div>
            <div style="font-size:11px;color:#000000;font-weight:normal;">3½ Floppy (A:)</div>
          </div>
          <div class="file-card explorer-drive-card" data-dir="/boot" style="display:flex;flex-direction:row;justify-content:flex-start;align-items:center;width:auto;text-align:left;gap:10px;cursor:pointer;padding:2px 4px;border-radius:0;">
            <div style="width:32px;height:32px;display:flex;align-items:center;justify-content:center;flex-shrink:0;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="28" height="28"><circle cx="16" cy="16" r="12" fill="#dbeafe" stroke="#2563eb" stroke-width="1.4"/><path d="M16 4A12 12 0 0 1 28 16L16 16Z" fill="#bfdbfe"/><circle cx="16" cy="16" r="4" fill="#ffffff" stroke="#64748b" stroke-width="1.2"/><circle cx="16" cy="16" r="1.4" fill="#94a3b8"/></svg></div>
            <div style="font-size:11px;color:#000000;font-weight:normal;">CD Drive (D:)</div>
          </div>
        </div>
      </div>
    </div>
  `;
}

export function renderExfatGridHtml(files: ExplorerNode[]): string {
  const showScrollbar = files.length > 12;
  const thumbPct = showScrollbar ? Math.max(18, Math.round((12 / files.length) * 100)) : 100;
  return `
    <div style="display:flex;width:100%;height:100%;max-height:100%;overflow:hidden;background-color:#ffffff;position:relative;box-sizing:border-box;">
      <div class="file-grid explorer-grid" style="flex:1;height:100%;overflow-y:auto;overflow-x:hidden;scrollbar-width:none;-ms-overflow-style:none;display:flex;flex-wrap:wrap;column-gap:6px;row-gap:8px;padding:6px 6px;align-content:flex-start;background-color:#ffffff;position:relative;box-sizing:border-box;">
        ${files.length === 0 ? '<div style="padding:16px;color:#666666;font-style:italic;">This folder is empty.</div>' : ''}
        ${files.map((f: ExplorerNode) => {
          const isDir = f.type === 'dir';
          const rawName = String(f.name || '');
          const isApp = Boolean(f.isAppContainer || f.extension === 'hrapp' || rawName.endsWith('.hrapp'));
          const badgeHtml = getFileBadge(rawName, isDir, isApp);
          const safeName = escapeHtmlFast(rawName);
          const safeDisplayName = escapeHtmlFast(formatExplorerFilename(rawName));
          const safeMeta = escapeHtmlFast(
            isDir ? 'Folder' : (isApp ? 'HR App' : VirtualFileSystem.formatBytes(f.size))
          );
          return `
            <div class="file-card" data-file-name="${safeName}" data-file-type="${isDir ? 'dir' : 'file'}" data-file-size="${Number(f.size) || 0}" title="${safeName}" style="width:120px;height:66px;display:flex;flex-direction:column;align-items:center;justify-content:flex-start;text-align:center;padding:1px 2px;margin:0;cursor:pointer;border-radius:0;user-select:none;box-sizing:border-box;">
              <div style="width:32px;height:30px;display:flex;align-items:center;justify-content:center;margin-bottom:2px;flex-shrink:0;">${badgeHtml}</div>
              <div class="file-name" style="font-size:9.5px;color:#000000;width:100%;max-width:116px;height:13px;white-space:nowrap;overflow:visible;line-height:13px;">${safeDisplayName}</div>
              <div class="file-meta" style="font-size:8.5px;color:#666666;margin-top:1px;height:11px;line-height:11px;font-variant-numeric:tabular-nums;">${safeMeta}</div>
            </div>
          `;
        }).join('')}
      </div>
      ${showScrollbar ? `
      <div class="xp-vscroll-rail" style="width:15px;flex:0 0 15px;height:100%;background-color:#ece9d8;border-left:1px solid #d4d0c8;display:flex;flex-direction:column;justify-content:space-between;user-select:none;box-sizing:border-box;">
        <div class="ex-scroll-up" title="Scroll Up" style="height:15px;flex:0 0 15px;background-color:#d4d0c8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #707070;border-bottom:1px solid #707070;display:flex;align-items:center;justify-content:center;font-size:8px;color:#000000;cursor:pointer;">&#9650;</div>
        <div class="ex-scroll-track" style="flex:1;min-height:0;position:relative;background-color:#f3f1e6;padding:1px;cursor:pointer;">
          <div class="ex-scroll-thumb" style="width:100%;height:${thumbPct}%;background-color:#c1d2ee;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;box-sizing:border-box;cursor:pointer;"></div>
        </div>
        <div class="ex-scroll-dn" title="Scroll Down" style="height:15px;flex:0 0 15px;background-color:#d4d0c8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #707070;border-bottom:1px solid #707070;display:flex;align-items:center;justify-content:center;font-size:8px;color:#000000;cursor:pointer;">&#9660;</div>
      </div>` : ''}
    </div>
  `;
}

export function renderExplorerDetailsTableHtml(files: ExplorerNode[]): string {
  return `
    <div class="ex-details-scroll" style="background-color:#ffffff;height:100%;position:relative;overflow-y:auto;overflow-x:hidden;">
      <table style="width:100%;border-collapse:collapse;font-size:11px;font-family:DejaVu Sans,sans-serif;table-layout:fixed;font-variant-numeric:tabular-nums;">
        <thead style="background:#ece9d8;color:#000000;border-bottom:1px solid #7f9db9;">
          <tr>
            <th style="width:43%;text-align:left;padding:3px 6px;border-right:1px solid #d1cbba;">Name</th>
            <th style="width:19%;text-align:left;padding:3px 6px;border-right:1px solid #d1cbba;">Type</th>
            <th style="width:16%;text-align:right;padding:3px 12px 3px 6px;border-right:1px solid #d1cbba;">Size</th>
            <th style="width:22%;text-align:left;padding:3px 6px 3px 10px;white-space:nowrap;">Date Modified</th>
          </tr>
        </thead>
        <tbody>
          ${files.map((f: ExplorerNode) => {
            const isDir = f.type === 'dir';
            const rawName = String(f.name || '');
            const isApp = Boolean(f.isAppContainer || f.extension === 'hrapp' || rawName.endsWith('.hrapp'));
            const miniSvg = isDir ? SVG_ICONS.xpTbFolders : (isApp ? VS6_SVG_ICONS.ideLogo : SVG_ICONS.xpRecentDocs);
            const safeName = escapeHtmlFast(rawName);
            const safeType = escapeHtmlFast(isDir ? 'Folder' : (isApp ? 'HR App' : 'File'));
            const safeSize = escapeHtmlFast(isDir ? '--' : VirtualFileSystem.formatBytes(f.size));
            const shortDate = escapeHtmlFast(String(f.dateModified || '2026-08-27').slice(0, 10));
            return `
              <tr class="file-row ex-detail-row" data-file-name="${safeName}" style="border-bottom:1px solid #f0f0f0;cursor:pointer;">
                <td style="padding:3px 6px;display:flex;align-items:center;gap:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                  <span style="width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${miniSvg}</span>
                  <span style="overflow:hidden;text-overflow:ellipsis;">${safeName}</span>
                </td>
                <td style="padding:3px 6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${safeType}</td>
                <td style="padding:3px 12px 3px 6px;text-align:right;white-space:nowrap;">${safeSize}</td>
                <td style="padding:3px 6px 3px 10px;white-space:nowrap;">${shortDate}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

export function renderExplorerHtml(): string {
  const initialFiles = VFS_INSTANCE.listDirectory('/mnt/exfat');
  return `
    <div class="explorer-container xp-explorer-skin" style="height:100%;display:flex;flex-direction:column;background-color:#ece9d8;border:1px solid #7f9db9;border-radius:0;box-shadow:none;box-sizing:border-box;color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;position:relative;">
      <!-- Menu Bar -->
      <div class="window-menubar" style="background-color:#ece9d8;border-bottom:1px solid #d1cbba;box-sizing:border-box;height:22px;padding:2px 8px;display:flex;align-items:center;justify-content:space-between;font-size:11px;position:relative;">
        <div class="menubar-items" style="display:flex;gap:12px;">
          <span class="menubar-item" style="cursor:pointer;padding:1px 4px;">File</span>
          <span class="menubar-item" style="cursor:pointer;padding:1px 4px;">Edit</span>
          <span class="menubar-item" style="cursor:pointer;padding:1px 4px;">View</span>
          <span class="menubar-item" style="cursor:pointer;padding:1px 4px;">Favorites</span>
          <span class="menubar-item" style="cursor:pointer;padding:1px 4px;">Tools</span>
          <span class="menubar-item" style="cursor:pointer;padding:1px 4px;">Help</span>
        </div>
        <div class="menubar-logo" style="width:16px;height:16px;display:flex;align-items:center;">
          ${VS6_SVG_ICONS.ideLogo}
        </div>
      </div>

      <!-- Standard Buttons Toolbar -->
      <div class="window-toolbar explorer-toolbar" style="background-color:#ece9d8;border-bottom:1px solid #d1cbba;box-sizing:border-box;height:34px;padding:3px 6px;display:flex;align-items:center;gap:4px;position:relative;">
        <div class="tb-back-btn ex-nav-btn" id="ex-back" title="Back" style="width:auto;height:auto;display:flex;align-items:center;gap:4px;cursor:pointer;padding:1px 4px;border-radius:0;background-color:#ece9d8;color:#000000;">
          ${SVG_ICONS.back}
          <span style="font-weight:bold;color:#000000;font-size:11px;">Back</span>
          <span style="font-size:8px;color:#666666;">▾</span>
        </div>
        <div class="ex-nav-btn" id="ex-forward" title="Forward" style="width:20px;height:20px;display:flex;align-items:center;justify-content:center;cursor:pointer;background-color:#ece9d8;color:#000000;">${SVG_ICONS.forward}</div>
        <div class="ex-nav-btn" id="ex-up" title="Up" style="width:auto;height:auto;padding:2px 6px;cursor:pointer;display:flex;align-items:center;gap:2px;background-color:#ece9d8;color:#000000;">
          ${SVG_ICONS.xpTbUp}
        </div>
        <div style="height:18px;width:1px;background:#aca899;margin:0;"></div>
        <div id="ex-search-btn" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 3px;color:#000000;">
          ${SVG_ICONS.xpTbSearch}
          <span style="font-size:11px;color:#000000;">Search</span>
        </div>
        <div id="ex-folders-btn" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 3px;color:#000000;">
          ${SVG_ICONS.xpTbFolders}
          <span style="font-size:11px;color:#000000;">Folders</span>
        </div>
        <div style="height:18px;width:1px;background:#aca899;margin:0;"></div>
        <div id="ex-toggle-grid" class="ex-toggle-grid" title="Toggle Icons / Details View" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 6px;color:#000000;">
          ${SVG_ICONS.xpTbViews}
          <span id="ex-view-label" style="font-size:10.5px;color:#000000;">Details</span>
        </div>
        <div id="ex-new-folder" title="New Folder" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 6px;color:#334155;">
          ${VS6_SVG_ICONS.folderPlus}
          <span style="font-size:10px;color:#000000;">Folder</span>
        </div>
        <div id="ex-new-file" title="New File (Ctrl+N)" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 6px;color:#334155;">
          ${VS6_SVG_ICONS.filePlus}
          <span style="font-size:10px;color:#000000;">File</span>
        </div>
        <div id="ex-sync-disk" title="Sync ExFAT Disk (Ctrl+S)" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 6px;color:#334155;">
          ${EX_SYNC_SVG}
          <span style="font-size:10px;color:#000000;">Sync</span>
        </div>
        <button id="ex-refresh" style="display:none;"></button>
        <button id="ex-toggle-list" class="ex-toggle-list" style="display:none;"></button>
      </div>

      <!-- Address Bar -->
      <div class="window-addressbar" style="background-color:#ece9d8;border-bottom:1px solid #d1cbba;box-sizing:border-box;height:28px;padding:2px 8px;display:flex;align-items:center;gap:6px;position:relative;">
        <span class="address-label" style="color:#444444;font-size:11px;">Address</span>
        <div class="address-input-wrapper" style="flex:1;max-width:380px;height:20px;background-color:#ffffff;border:1px solid #7f9db9;box-sizing:border-box;display:flex;align-items:center;padding:0 4px;gap:4px;position:relative;">
          <span id="ex-address-icon" style="width:16px;height:16px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.xpTabComputer}</span>
          <div class="ex-breadcrumb" id="ex-path" style="flex:1;font-size:11px;color:#000000;background-color:#ffffff;outline:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;cursor:text;">C:\\</div>
          <input type="text" id="ex-address-input" style="flex:1;font-size:11px;color:#000000;outline:none;border:none;background:transparent;display:none;" value="/mnt/exfat" />
          <span style="color:#666;font-size:9px;cursor:pointer;">▾</span>
        </div>
        <input type="text" class="ex-search" id="ex-search-input" placeholder="Search..." style="display:none;width:100px;height:18px;background-color:#ffffff;color:#000000;border:1px solid #7f9db9;padding:0 4px;font-size:10px;" />
        <div class="address-go-btn" id="ex-go-btn" style="display:flex;align-items:center;gap:4px;cursor:pointer;margin-left:2px;">
          ${SVG_ICONS.goArrow}
          <span style="font-size:11px;color:#000000;">Go</span>
        </div>
      </div>

      <!-- Main Explorer Body -->
      <div class="explorer-body" style="flex:1;min-height:0;display:flex;background-color:#ffffff;border:1px solid #7f9db9;box-sizing:border-box;position:relative;overflow:hidden;">
        <div class="explorer-sidebar" style="width:186px;flex:0 0 186px;background-color:#7ba2e7;border-right:1px solid #709cd2;padding:6px 8px;display:flex;flex-direction:column;gap:5px;box-sizing:border-box;position:relative;overflow-y:auto;">
          <div class="sidebar-panel" style="background-color:#d6dff7;border:1px solid #709cd2;box-sizing:border-box;border-radius:0;box-shadow:none;position:relative;">
            <div class="sidebar-panel-header" style="background-color:#c6d3f7;border-bottom:1px solid #709cd2;box-sizing:border-box;color:#215dc6;font-weight:bold;font-size:11px;padding:3px 8px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;border-radius:0;box-shadow:none;">
              <span>System Tasks</span>
              <span style="color:#215dc6;display:flex;align-items:center;">${EX_CHEVRON_UP_SVG}</span>
            </div>
            <div class="sidebar-panel-content" style="padding:4px 8px;display:flex;flex-direction:column;gap:3px;background-color:#d6dff7;border-radius:0;box-sizing:border-box;">
              <a class="sidebar-task-item tree-item" data-action="sysinfo" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpTaskSysInfo}
                <span>View system information</span>
              </a>
              <a class="sidebar-task-item tree-item" data-action="addremove" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpTaskAddRemove}
                <span>Add or remove programs</span>
              </a>
              <a class="sidebar-task-item tree-item" data-action="settings" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpTaskSettings}
                <span>Change a setting</span>
              </a>
            </div>
          </div>

          <div class="sidebar-panel" style="background-color:#d6dff7;border:1px solid #709cd2;box-sizing:border-box;border-radius:0;box-shadow:none;position:relative;">
            <div class="sidebar-panel-header" style="background-color:#c6d3f7;border-bottom:1px solid #709cd2;box-sizing:border-box;color:#215dc6;font-weight:bold;font-size:11px;padding:3px 8px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;border-radius:0;box-shadow:none;">
              <span>Other Places</span>
              <span style="color:#215dc6;display:flex;align-items:center;">${EX_CHEVRON_UP_SVG}</span>
            </div>
            <div class="sidebar-panel-content" style="padding:4px 8px;display:flex;flex-direction:column;gap:3px;background-color:#d6dff7;border-radius:0;box-sizing:border-box;">
              <a class="sidebar-task-item tree-item" data-dir="my-computer" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpTabComputer}
                <span>My Computer</span>
              </a>
              <a class="sidebar-task-item tree-item" data-dir="/mnt/exfat" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpOtherComputer}
                <span>Local Disk (C:)</span>
              </a>
              <a class="sidebar-task-item tree-item" data-dir="/mnt/usb" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpSafelyRemove}
                <span>USB Flash (E:)</span>
              </a>
              <a class="sidebar-task-item tree-item" data-dir="/home" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpDocs}
                <span>My Documents</span>
              </a>
              <a class="sidebar-task-item tree-item" data-dir="/apps" style="display:flex;align-items:center;gap:6px;color:#0c327d;text-decoration:none;font-size:10px;cursor:pointer;height:17px;padding:1px 0;box-sizing:border-box;">
                ${SVG_ICONS.xpOtherControl}
                <span>Control Panel</span>
              </a>
            </div>
          </div>

          <div class="sidebar-panel ex-inspector" style="background-color:#d6dff7;border:1px solid #709cd2;box-sizing:border-box;border-radius:0;box-shadow:none;margin-top:auto;position:relative;">
            <div class="sidebar-panel-header" style="background-color:#215dc6;border-bottom:1px solid #003c74;box-sizing:border-box;color:#ffffff;font-weight:bold;font-size:11px;padding:3px 8px;display:flex;justify-content:space-between;align-items:center;border-radius:0;box-shadow:none;">
              <span>Details</span>
              <span style="color:#ffffff;display:flex;align-items:center;">${EX_CHEVRON_UP_WHITE_SVG}</span>
            </div>
            <div class="sidebar-panel-content" id="ex-details-content" style="padding:4px 8px;font-size:10px;color:#0c327d;background-color:#d6dff7;border-radius:0;box-sizing:border-box;">
              <div style="font-weight:bold;">Local Disk (C:)</div>
              <div style="color:#334155;margin-top:1px;">Local Drive</div>
            </div>
          </div>
        </div>

        <div class="explorer-splitter" id="ex-sidebar-splitter" title="Drag to resize sidebar" style="width:4px;flex:0 0 4px;background-color:#c6d3f7;border-right:1px solid #709cd2;cursor:ew-resize;user-select:none;"></div>
        <div class="explorer-content explorer-grid" id="ex-grid" style="flex:1;min-height:0;height:100%;padding:0;background-color:#ffffff;border:none;border-radius:0;box-shadow:none;box-sizing:border-box;position:relative;overflow:hidden;">${renderExfatGridHtml(initialFiles)}</div>
      </div>

      <!-- Status Bar -->
      <div id="ex-status-bar" style="background-color:#ece9d8;border-top:1px solid #d1cbba;height:20px;padding:2px 8px;display:flex;align-items:center;justify-content:space-between;font-size:10px;color:#444444;position:relative;font-variant-numeric:tabular-nums;">
        <span id="ex-status-items">${initialFiles.length} objects</span>
        <span id="ex-bcache-hud" style="font-size:9.5px;color:#003399;font-variant-numeric:tabular-nums;">ExFAT Cache Ready</span>
        <span id="ex-status-size">Local Disk (C:)</span>
      </div>
      <div style="position:absolute;left:-3000px;top:-3000px;width:1px;height:1px;overflow:hidden;visibility:visible;">${EX_SYNC_SVG}${getFileBadge('a.html', false, false)}${getFileBadge('a.wasm', false, false)}${getFileBadge('a.hr', false, false)}${getFileBadge('a.png', false, false)}${getFileBadge('a.ttf', false, false)}${getFileBadge('a.txt', false, false)}${getFileBadge('a.hrapp', false, true)}</div>
    </div>
  `;
}
