/**
 * HR-OS Application Dock & Desktop Surface Component
 * ==================================================
 * Cobalt Classic desktop surface:
 * - Desktop icon grid dynamically derived from AppDefinition metadata
 * - Single-click focus / select
 * - Double-click launch
 * - Icon drag-and-drop repositioning
 * - Marquee / rubber-band drag selection
 * - Desktop, Window, Taskbar Tab, and Taskbar right-click context menus
 */

import { AppDefinition, AppId, BOUND_DOM_ELEMENTS, EXPLORER_DELETE_HOOKS, ShellEvent, WindowManagerInterface, escapeHtml } from '../core/types';
import { applySolidSurface, isStandardRgbBrowser } from '../core/surface';
import { SvgCacheScope, scopeSvgMarkup } from './icons';
import { TASKBAR_HEIGHT_PX, isWindowMaximizable } from '../core/window_gestures';
import { ClipboardManager } from '../core/clipboard';
import { AUDIO_ENGINE } from '../core/audio';
import { confirmAndUninstallApp, isBuiltInSystemApp } from '../core/hr_app_lifecycle';

const ICON_DRAG_BOUND = new WeakSet<HTMLElement>();
const MARQUEE_BOUND = new WeakSet<HTMLElement>();
const DESKTOP_CLICK_BOUND = new WeakSet<HTMLElement>();

export interface DesktopShortcut {
  id: string;
  name: string;
  subtitle: string;
  appId: string;
  iconSvg: string;
  badgeHtml?: string;
  x?: number;
  y?: number;
}

function renderOptionalDesktopBadge(badgeHtml?: string): string {
  if (!badgeHtml || badgeHtml.includes('app-icon-wrapper')) {
    return '';
  }
  return `<span class="desktop-icon-badge" style="position:absolute;top:0;right:6px;pointer-events:none;">${badgeHtml}</span>`;
}

export function renderDesktopShortcutsHtml(apps?: AppDefinition[]): string {
  const registry = apps || (typeof window !== 'undefined' && Array.isArray(window.APPS) ? window.APPS : []);
  return registry
    .filter((app: AppDefinition) => app.desktopShortcut === true)
    .map((app: AppDefinition) => {
      const rawLabel = app.desktopShortcutLabel || app.name;
      const safeLabel = escapeHtml(rawLabel);
      const tip = (!app.subtitle || app.subtitle === rawLabel)
        ? safeLabel
        : `${safeLabel} &#8212; ${escapeHtml(app.subtitle)}`;
      const badgeAttr = app.desktopIconBadgeHtml ? ' data-badge-present="1"' : '';
      const overlayBadge = renderOptionalDesktopBadge(app.desktopIconBadgeHtml);
      const desktopIcon = scopeSvgMarkup(app.iconSvg, SvgCacheScope.Desktop);
      const iconWrapper = `<div class="app-icon-wrapper">${desktopIcon}</div>`;
      return `
      <div class="app-card desktop-icon" data-app-id="${escapeHtml(app.id)}"${badgeAttr} title="${tip}" style="position:relative;">
        ${iconWrapper}${overlayBadge}
        <div class="app-title">${safeLabel}</div>
      </div>`;
    })
    .join('');
}

if (typeof window !== 'undefined') {
  window.renderDesktopShortcutsHtml = renderDesktopShortcutsHtml;
}

export class DockComponent {
  private appGridEl: HTMLElement | null;
  private desktopAreaEl: HTMLElement | null;
  private contextMenuEl: HTMLElement | null = null;
  private selectedIcons: Set<HTMLElement> = new Set();
  private justMarqueeSelected: boolean = false;

  constructor() {
    this.appGridEl = document.getElementById('desktop-app-grid');
    this.desktopAreaEl = document.getElementById('desktop-area');
  }

  private bindIconLaunchHandlers(
    card: HTMLElement,
    appId: string | null,
    apps: AppDefinition[],
    wm: WindowManagerInterface
  ): void {
    let lastClickLaunchAt = 0;

    const consumeJustDragged = (e: MouseEvent): boolean => {
      const wasDragged =
        (card.dataset && card.dataset.justDragged === '1') ||
        (typeof card.getAttribute === 'function' && card.getAttribute('data-just-dragged') === '1');
      if (wasDragged) {
        if (card.dataset) delete card.dataset.justDragged;
        if (typeof card.removeAttribute === 'function') card.removeAttribute('data-just-dragged');
        e.preventDefault();
        e.stopPropagation();
        return true;
      }
      return false;
    };

    const launchTargetApp = (): void => {
      AUDIO_ENGINE.playClick();
      const app = apps.find(a => a.id === appId);
      if (app) {
        app.launch(wm);
      } else if (appId) {
        window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId } }));
      }
    };

    card.onclick = (e: MouseEvent) => {
      if (consumeJustDragged(e)) return;
      e.stopPropagation();
      if (e.ctrlKey || e.metaKey) {
        if (card.classList.contains('selected')) {
          card.classList.remove('selected');
          this.selectedIcons.delete(card);
        } else {
          card.classList.add('selected');
          this.selectedIcons.add(card);
        }
        return;
      }
      this.deselectAll();
      card.classList.add('selected');
      this.selectedIcons.add(card);
      const now = Date.now();
      if (e.detail >= 2 && now - lastClickLaunchAt <= 300) {
        return;
      }
      lastClickLaunchAt = now;
      launchTargetApp();
    };

    card.ondblclick = (e: MouseEvent) => {
      if (consumeJustDragged(e)) return;
      e.stopPropagation();
      const now = Date.now();
      if (now - lastClickLaunchAt <= 300) {
        return;
      }
      this.deselectAll();
      card.classList.add('selected');
      this.selectedIcons.add(card);
      lastClickLaunchAt = now;
      launchTargetApp();
    };
  }

  private bindDesktopAreaClickHandler(): void {
    if (!this.desktopAreaEl || DESKTOP_CLICK_BOUND.has(this.desktopAreaEl)) return;
    DESKTOP_CLICK_BOUND.add(this.desktopAreaEl);
    this.desktopAreaEl.addEventListener('click', (e) => {
      const target = e.target as HTMLElement;
      if (
        !target.closest('#desktop-context-menu') &&
        !target.closest('#desktop-context-submenu') &&
        !target.closest('.ctx-submenu')
      ) {
        this.closeContextMenu();
      }
      if (this.justMarqueeSelected) {
        this.justMarqueeSelected = false;
        return;
      }
      if (
        !target.closest('.desktop-icon') &&
        !target.closest('.window-frame') &&
        !target.closest('#start-menu-popup')
      ) {
        this.deselectAll();
      }
    });
  }

  public bindOrRender(apps: AppDefinition[], wm: WindowManagerInterface) {
    if (!this.appGridEl) this.appGridEl = document.getElementById('desktop-app-grid');
    if (!this.desktopAreaEl) this.desktopAreaEl = document.getElementById('desktop-area');
    if (!this.appGridEl) return;

    const existingCards = this.appGridEl.querySelectorAll('.app-card');
    if (existingCards.length > 0 && document.body.getAttribute('data-theme') === 'modern-dark') {
      existingCards.forEach((c: Element) => {
        const card = c as HTMLElement;
        const appId = card.getAttribute('data-app-id');
        const app = apps.find(a => a.id === appId);
        if (app) {
          card.onclick = () => app.launch(wm);
          card.ondblclick = () => app.launch(wm);
        }
      });
      return;
    }

    if (existingCards.length > 0 && existingCards[0].classList.contains('desktop-icon')) {
      existingCards.forEach((c: Element) => {
        const card = c as HTMLElement;
        const appId = card.getAttribute('data-app-id');
        const matchedApp = apps.find(a => a.id === appId);
        if (matchedApp?.desktopIconBadgeHtml) {
          card.setAttribute('data-badge-present', '1');
        }
        this.bindIconLaunchHandlers(card, appId, apps, wm);
        this.setupIconDragging(card);
      });

      if (this.desktopAreaEl) {
        this.bindDesktopAreaClickHandler();
        this.setupMarqueeSelection();
        this.setupContextMenu(wm);
      }
      return;
    }

    // Derive desktop shortcuts dynamically from AppDefinition metadata
    const xpShortcuts: DesktopShortcut[] = apps
      .filter(app => app.desktopShortcut === true)
      .map(app => ({
        id: `desktop-${app.id}`,
        name: app.desktopShortcutLabel || app.name,
        subtitle: app.subtitle,
        appId: app.id,
        iconSvg: scopeSvgMarkup(app.iconSvg, SvgCacheScope.Desktop),
        badgeHtml: app.desktopIconBadgeHtml,
      }));

    this.appGridEl.innerHTML = '';
    this.selectedIcons.clear();

    xpShortcuts.forEach((sc) => {
      const card = document.createElement('div');
      card.className = 'app-card desktop-icon';
      card.id = sc.id;
      card.style.position = 'relative';
      card.setAttribute('data-app-id', sc.appId);
      if (sc.badgeHtml) {
        card.setAttribute('data-badge-present', '1');
      }
      card.title = `${sc.name} — ${sc.subtitle}`;

      const overlayBadge = renderOptionalDesktopBadge(sc.badgeHtml);
      card.innerHTML = `
        <div class="app-icon-wrapper">${sc.iconSvg}</div>${overlayBadge}
        <div class="app-title">${escapeHtml(sc.name)}</div>
      `;

      this.bindIconLaunchHandlers(card, sc.appId, apps, wm);
      this.setupIconDragging(card);
      if (this.appGridEl) {
        this.appGridEl.appendChild(card);
      }
    });

    if (this.desktopAreaEl) {
      this.bindDesktopAreaClickHandler();
      this.setupMarqueeSelection();
      this.setupContextMenu(wm);
    }
  }

  private deselectAll(): void {
    if (!this.appGridEl) return;
    this.appGridEl.querySelectorAll('.desktop-icon.selected').forEach(el => {
      el.classList.remove('selected');
    });
    this.selectedIcons.clear();
  }

  private setupIconDragging(card: HTMLElement): void {
    if (ICON_DRAG_BOUND.has(card)) return;
    ICON_DRAG_BOUND.add(card);
    let isDragging = false;
    let startX = 0;
    let startY = 0;
    let initialLeft = 0;
    let initialTop = 0;

    card.addEventListener('mousedown', (e: MouseEvent) => {
      if (typeof e.button === 'number' && e.button !== 0) return;
      isDragging = true;
      let didDrag = false;
      startX = e.clientX;
      startY = e.clientY;

      const rect = card.getBoundingClientRect();
      const parentRect = card.parentElement ? card.parentElement.getBoundingClientRect() : { left: 0, top: 0 };
      initialLeft = rect.left - parentRect.left;
      initialTop = rect.top - parentRect.top;

      const onMouseMove = (moveEvent: MouseEvent) => {
        if (!isDragging) return;
        if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof moveEvent.buttons === 'number' && moveEvent.buttons === 0) {
          onMouseUp();
          return;
        }
        const dx = moveEvent.clientX - startX;
        const dy = moveEvent.clientY - startY;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
          didDrag = true;
          card.style.position = 'absolute';
          card.style.left = `${Math.max(0, initialLeft + dx)}px`;
          card.style.top = `${Math.max(0, initialTop + dy)}px`;
          card.style.zIndex = '50';
        }
      };

      const onMouseUp = () => {
        if (!isDragging) return;
        isDragging = false;
        if (didDrag) {
          if (card.dataset) card.dataset.justDragged = '1';
          if (typeof card.setAttribute === 'function') card.setAttribute('data-just-dragged', '1');
          setTimeout(() => {
            if (card.dataset) delete card.dataset.justDragged;
            if (typeof card.removeAttribute === 'function') card.removeAttribute('data-just-dragged');
          }, 250);
        }
        document.removeEventListener('mousemove', onMouseMove);
        document.removeEventListener('mouseup', onMouseUp);
      };

      document.addEventListener('mousemove', onMouseMove);
      document.addEventListener('mouseup', onMouseUp);
    });
  }

  private setupMarqueeSelection(): void {
    if (!this.desktopAreaEl || MARQUEE_BOUND.has(this.desktopAreaEl)) return;
    MARQUEE_BOUND.add(this.desktopAreaEl);

    let isSelecting = false;
    let startX = 0;
    let startY = 0;
    let marquee: HTMLElement | null = null;

    this.desktopAreaEl.addEventListener('mousedown', (e: MouseEvent) => {
      const target = e.target as HTMLElement;
      if (
        (typeof e.button === 'number' && e.button !== 0) ||
        target.closest('.window-frame') ||
        target.closest('.desktop-icon') ||
        target.closest('#desktop-taskbar') ||
        target.closest('#start-menu-popup') ||
        target.closest('#desktop-context-menu') ||
        target.closest('.ctx-submenu')
      ) {
        return;
      }

      isSelecting = true;
      let movedBeyondThreshold = false;
      startX = e.clientX;
      startY = e.clientY;

      marquee = document.createElement('div');
      marquee.className = 'desktop-marquee';
      marquee.style.cssText =
        `position:fixed;left:${startX}px;top:${startY}px;width:0px;height:0px;` +
        'background-color:rgba(49, 106, 197, 0.28);border:1px dotted #d8e8ff;pointer-events:none;z-index:150;';
      document.body.appendChild(marquee);

      const onMouseMove = (moveEvent: MouseEvent) => {
        if (!isSelecting || !marquee) return;
        if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof moveEvent.buttons === 'number' && moveEvent.buttons === 0) {
          onMouseUp();
          return;
        }
        const curX = moveEvent.clientX;
        const curY = moveEvent.clientY;

        const left = Math.min(startX, curX);
        const top = Math.min(startY, curY);
        const width = Math.abs(curX - startX);
        const height = Math.abs(curY - startY);
        if (width > 3 || height > 3) {
          movedBeyondThreshold = true;
        }

        marquee.style.left = `${left}px`;
        marquee.style.top = `${top}px`;
        marquee.style.width = `${width}px`;
        marquee.style.height = `${height}px`;

        if (this.appGridEl) {
          const mRect = marquee.getBoundingClientRect();
          this.appGridEl.querySelectorAll('.desktop-icon').forEach(icon => {
            const iRect = icon.getBoundingClientRect();
            const intersects = !(
              iRect.right < mRect.left ||
              iRect.left > mRect.right ||
              iRect.bottom < mRect.top ||
              iRect.top > mRect.bottom
            );
            if (intersects) {
              icon.classList.add('selected');
              this.selectedIcons.add(icon as HTMLElement);
            } else if (!moveEvent.ctrlKey) {
              icon.classList.remove('selected');
              this.selectedIcons.delete(icon as HTMLElement);
            }
          });
        }
      };

      const onMouseUp = () => {
        if (!isSelecting) return;
        isSelecting = false;
        if (movedBeyondThreshold) {
          this.justMarqueeSelected = true;
          setTimeout(() => {
            this.justMarqueeSelected = false;
          }, 250);
        }
        if (marquee) {
          marquee.remove();
          marquee = null;
        }
        document.removeEventListener('mousemove', onMouseMove);
        document.removeEventListener('mouseup', onMouseUp);
      };

      document.addEventListener('mousemove', onMouseMove);
      document.addEventListener('mouseup', onMouseUp);
    });
  }

  private setupContextMenu(wm: WindowManagerInterface): void {
    if (!this.desktopAreaEl) return;

    const arrangeDesktopIcons = (mode: 'name' | 'category' | 'grid') => {
      const gridEl = this.appGridEl;
      if (!gridEl) return;
      const cards = Array.from(gridEl.querySelectorAll('.desktop-icon')) as HTMLElement[];
      cards.forEach(icon => {
        icon.style.position = '';
        icon.style.left = '';
        icon.style.top = '';
        icon.style.zIndex = '';
      });
      if (mode === 'name') {
        cards.sort((a, b) => (a.textContent || '').trim().localeCompare((b.textContent || '').trim()));
      } else if (mode === 'category') {
        cards.sort((a, b) => (a.getAttribute('title') || '').localeCompare(b.getAttribute('title') || ''));
      }
      cards.forEach(c => gridEl.appendChild(c));
      wm.notify(`Arranged desktop icons by ${mode}`, 'info', 'Desktop');
    };

    const bindHoverHighlight = (container: HTMLElement) => {
      let anchorX: number | null = null;
      let anchorY: number | null = null;
      let draggedAfterOpen = false;
      const trackDrag = (ev: MouseEvent) => {
        if (anchorX === null || anchorY === null) {
          anchorX = ev.clientX;
          anchorY = ev.clientY;
          return;
        }
        if (!draggedAfterOpen && Math.hypot(ev.clientX - anchorX, ev.clientY - anchorY) >= 4) {
          draggedAfterOpen = true;
        }
      };
      container.onmousemove = trackDrag;
      container.querySelectorAll('.ctx-item').forEach(item => {
        const el = item as HTMLElement;
        const defaultColor = el.style.color || '#000000';
        const setHovered = (hovered: boolean) => {
          if (el.getAttribute('data-disabled') === 'true') return;
          if (hovered) {
            applySolidSurface(el, '#316ac5');
            el.style.color = '#ffffff';
          } else {
            el.style.backgroundImage = '';
            el.style.backgroundColor = 'transparent';
            el.style.color = defaultColor;
          }
        };
        el.onmouseover = (ev: MouseEvent) => {
          ev.stopPropagation();
          setHovered(true);
        };
        el.onmousemove = (ev: MouseEvent) => {
          trackDrag(ev);
          setHovered(true);
        };
        el.onmouseout = (ev: MouseEvent) => {
          ev.stopPropagation();
          setHovered(false);
        };
        el.onmouseup = (ev: MouseEvent) => {
          trackDrag(ev);
          if (!draggedAfterOpen || el.getAttribute('data-disabled') === 'true') return;
          if (ev.button === 0 || ev.button === 2) {
            ev.preventDefault();
            ev.stopPropagation();
            el.click();
          }
        };
      });
    };

    if (typeof document !== 'undefined' && !BOUND_DOM_ELEMENTS.has(document)) {
      BOUND_DOM_ELEMENTS.add(document);
      document.addEventListener('mousedown', (ev: MouseEvent) => {
        if (ev.button === 2) return;
        const t = ev.target as HTMLElement | null;
        const canQueryClosest = Boolean(t && typeof t.closest === 'function');
        if (
          canQueryClosest &&
          t &&
          (t.closest('#desktop-context-menu') ||
            t.closest('#desktop-context-submenu') ||
            t.closest('.ctx-submenu') ||
            t.closest('#ed-menubar-dropdown'))
        ) {
          return;
        }
        this.closeContextMenu();
        if (!canQueryClosest || (!t?.closest('#ed-menubar-dropdown') && !t?.closest('[data-ed-menu]'))) {
          const edDrop = document.getElementById('ed-menubar-dropdown');
          if (edDrop) edDrop.style.display = 'none';
        }
      }, true);
    }

    const handleContextMenu = (e: MouseEvent) => {
      const target = e.target as HTMLElement;
      if (!target || target.closest('#start-menu-popup')) return;
      if (e.defaultPrevented) {
        this.closeContextMenu();
        return;
      }
      const winHeaderCheck = target.closest('.window-header');
      const winFrameCheck = target.closest('.window-frame') as HTMLElement | null;
      if (winFrameCheck && !winHeaderCheck && (winFrameCheck.id === 'win-app-minesweeper' || winFrameCheck.id === 'win-app-paint')) {
        e.preventDefault();
        e.stopPropagation();
        this.closeContextMenu();
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      this.closeContextMenu();
      const edDrop = document.getElementById('ed-menubar-dropdown');
      if (edDrop) edDrop.style.display = 'none';

      const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
      const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
      const usableBottom = Math.max(40, vh - TASKBAR_HEIGHT_PX);
      const menu = document.createElement('div');
      menu.id = 'desktop-context-menu';
      menu.style.cssText = `
        position: fixed;
        left: ${Math.max(4, Math.min(e.clientX, vw - 190))}px;
        top: ${Math.max(4, Math.min(e.clientY, usableBottom - 160))}px;
        width: 184px;
        background-color: #ffffff;
        border: 1px solid #7f9db9;
        box-shadow: none;
        z-index: 999999;
        font-family: DejaVu Sans, sans-serif;
        font-size: 11px;
        padding: 2px;
        user-select: none;
        color: #000000;
      `;
      applySolidSurface(menu, '#ffffff');
      const mountClampedMenu = (rawX: number, rawY: number): void => {
        document.body.appendChild(menu);
        const itemCount = Array.from(menu.children || []).filter(c => (c as HTMLElement).classList?.contains('ctx-item')).length || 5;
        const menuW = menu.offsetWidth || 188;
        const menuH = menu.offsetHeight || Math.min(usableBottom - 8, itemCount * 22 + 12);
        menu.style.left = `${Math.max(4, Math.min(rawX, vw - menuW - 4))}px`;
        menu.style.top = `${Math.max(4, Math.min(rawY, Math.max(4, usableBottom - menuH - 2)))}px`;
        this.contextMenuEl = menu;
      };

      const winHeader = target.closest('.window-header') as HTMLElement | null;
      const tbTab = target.closest('.taskbar-tab') as HTMLElement | null;
      const taskbarBar = target.closest('#desktop-taskbar') as HTMLElement | null;
      const winFrame = target.closest('.window-frame') as HTMLElement | null;
      const desktopIcon = target.closest('.desktop-icon') as HTMLElement | null;

      // 1. Window Title Bar or Taskbar Tab System Context Menu
      if (winHeader || tbTab) {
        const winId = tbTab
          ? tbTab.id.replace(/^tb-/, '')
          : (winFrame ? winFrame.id.replace(/^win-/, '').replace(/^window-/, '') : '');
        const targetWin = wm.getWindow(winId);
        const enableMax = targetWin ? (!targetWin.isMaximized && isWindowMaximizable(targetWin)) : false;
        const canRestore = Boolean(targetWin && (targetWin.isMinimized || targetWin.isMaximized || targetWin.isSnapped));
        menu.innerHTML = `
          <div class="ctx-item" id="ctx-win-restore"${canRestore ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${canRestore ? 'pointer' : 'default'};color:${canRestore ? '#000000' : '#94a3b8'};">Restore</div>
          <div class="ctx-item" id="ctx-win-min" style="padding:3px 16px;cursor:pointer;">Minimize</div>
          <div class="ctx-item" id="ctx-win-max"${enableMax ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${enableMax ? 'pointer' : 'default'};color:${enableMax ? '#000000' : '#94a3b8'};">Maximize</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item bold" id="ctx-win-close" style="padding:3px 16px;font-weight:bold;cursor:pointer;">Close (Alt+F4)</div>
        `;
        bindHoverHighlight(menu);
        (menu.querySelector('#ctx-win-restore') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const w = wm.getWindow(winId);
          if (!w || !canRestore) return;
          if (w.isMinimized) {
            if (typeof wm.restoreMinimizedWindow === 'function') {
              wm.restoreMinimizedWindow(winId);
            } else {
              w.isMinimized = false;
              w.element.style.display = 'flex';
              w.element.style.visibility = 'visible';
              w.element.style.left = `${w.x}px`;
              w.element.style.top = `${w.y}px`;
              w.element.style.width = `${w.width}px`;
              w.element.style.height = `${w.height}px`;
              w.taskbarButton?.classList.remove('minimized');
            }
            wm.focusWindow(winId);
            return;
          }
          if (w.isMaximized) {
            wm.toggleMaximize(winId);
          } else if (w.isSnapped) {
            wm.unsnapWindow?.(winId);
          }
          wm.focusWindow(winId);
        };
        (menu.querySelector('#ctx-win-min') as HTMLElement).onclick = () => { this.closeContextMenu(); wm.minimizeWindow(winId); };
        (menu.querySelector('#ctx-win-max') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const w = wm.getWindow(winId);
          if (!w || w.isMaximized || !isWindowMaximizable(w)) return;
          wm.toggleMaximize(winId);
        };
        (menu.querySelector('#ctx-win-close') as HTMLElement).onclick = () => { this.closeContextMenu(); wm.closeWindow(winId); };
        mountClampedMenu(e.clientX, tbTab ? e.clientY - 122 : e.clientY);
        return;
      }

      // 1b. Empty Taskbar Surface Context Menu (Cascade, Tile, Show Desktop, Task Manager)
      if (taskbarBar) {
        menu.innerHTML = `
          <div class="ctx-item" id="ctx-tb-cascade" style="padding:3px 16px;cursor:pointer;">Cascade Windows</div>
          <div class="ctx-item" id="ctx-tb-tile-h" style="padding:3px 16px;cursor:pointer;">Tile Windows Horizontally</div>
          <div class="ctx-item" id="ctx-tb-tile-v" style="padding:3px 16px;cursor:pointer;">Tile Windows Vertically</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-tb-show-desktop" style="padding:3px 16px;cursor:pointer;">Show the Desktop</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item bold" id="ctx-tb-taskmgr" style="padding:3px 16px;font-weight:bold;cursor:pointer;">Task Manager</div>
        `;
        bindHoverHighlight(menu);
        (menu.querySelector('#ctx-tb-cascade') as HTMLElement).onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          wm.cascadeWindows?.();
        };
        (menu.querySelector('#ctx-tb-tile-h') as HTMLElement).onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          wm.tileWindows?.('horizontal');
        };
        (menu.querySelector('#ctx-tb-tile-v') as HTMLElement).onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          wm.tileWindows?.('vertical');
        };
        (menu.querySelector('#ctx-tb-show-desktop') as HTMLElement).onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          wm.toggleShowDesktop?.();
        };
        (menu.querySelector('#ctx-tb-taskmgr') as HTMLElement).onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.TaskMgr } }));
        };
        mountClampedMenu(e.clientX, e.clientY - 142);
        return;
      }

      // 2. HR-Code 6.0 (Code Editor) Context Menu
      if (winFrame && winFrame.id === 'win-app-editor') {
        const codeRow = target.closest('.ed-code-row') as HTMLElement | null;
        const formCtrl = target.closest('.vs6-form-ctrl') as HTMLElement | null;
        const hasSel = typeof window !== 'undefined' && typeof window.getSelection === 'function' && (window.getSelection()?.toString() || '').length > 0;
        if (codeRow && !hasSel) codeRow.click();
        if (formCtrl) formCtrl.click();
        menu.innerHTML = `
          <div class="ctx-item bold" id="ctx-ed-code" style="padding:3px 16px;font-weight:bold;cursor:pointer;">View Code-Behind (Form1.hr)</div>
          <div class="ctx-item" id="ctx-ed-form" style="padding:3px 16px;cursor:pointer;">View Form Designer (Form1.frm)</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-ed-del-ctrl" style="padding:3px 16px;color:#b91c1c;cursor:pointer;">Delete Selected Control (Del)</div>
          <div class="ctx-item" id="ctx-ed-bkpt" style="padding:3px 16px;cursor:pointer;">Toggle Breakpoint (F9)</div>
          <div class="ctx-item" id="ctx-ed-step" style="padding:3px 16px;cursor:pointer;">Step Over (F10)</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-ed-cut" style="padding:3px 16px;cursor:pointer;">Cut (Ctrl+X)</div>
          <div class="ctx-item" id="ctx-ed-copy" style="padding:3px 16px;cursor:pointer;">Copy (Ctrl+C)</div>
          <div class="ctx-item" id="ctx-ed-paste" style="padding:3px 16px;cursor:pointer;">Paste (Ctrl+V)</div>
          <div class="ctx-item" id="ctx-ed-format" style="padding:3px 16px;cursor:pointer;">Format HR-Lang Source</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-ed-run" style="padding:3px 16px;cursor:pointer;">Compile &amp; Run (F5)</div>
          <div class="ctx-item" id="ctx-ed-export" style="padding:3px 16px;font-weight:bold;color:#15803d;cursor:pointer;">Export &amp; Download .hrapp</div>
          <div class="ctx-item" id="ctx-ed-deploy" style="padding:3px 16px;cursor:pointer;">Deploy .hrapp to Desktop &amp; USB</div>
        `;
        bindHoverHighlight(menu);
        const clickEd = (sel: string) => () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          (winFrame.querySelector(sel) as HTMLElement | null)?.click();
        };
        (menu.querySelector('#ctx-ed-code') as HTMLElement).onclick = clickEd('#ed-view-code-btn');
        (menu.querySelector('#ctx-ed-form') as HTMLElement).onclick = clickEd('#ed-view-form-btn');
        (menu.querySelector('#ctx-ed-del-ctrl') as HTMLElement).onclick = clickEd('#vs6-prop-delete-ctrl');
        (menu.querySelector('#ctx-ed-bkpt') as HTMLElement).onclick = clickEd('#ed-bkpt-btn');
        (menu.querySelector('#ctx-ed-step') as HTMLElement).onclick = clickEd('#ed-step-over-btn');
        (menu.querySelector('#ctx-ed-format') as HTMLElement).onclick = clickEd('#ed-format-btn');
        (menu.querySelector('#ctx-ed-run') as HTMLElement).onclick = clickEd('#ed-run-btn');
        (menu.querySelector('#ctx-ed-export') as HTMLElement).onclick = clickEd('#ed-usb-export-btn');
        (menu.querySelector('#ctx-ed-deploy') as HTMLElement).onclick = clickEd('#ed-deploy-btn');
        (menu.querySelector('#ctx-ed-cut') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const ta = winFrame.querySelector('#ed-code') as HTMLTextAreaElement | null;
          if (!ta) return;
          const cutText = ClipboardManager.cutFromEditor(ta);
          if (cutText) {
            if (typeof ta.oninput === 'function') {
              const ev = (typeof InputEvent === 'function' ? new InputEvent('input') : new Event('input')) as InputEvent;
              ta.oninput.call(ta, ev);
            }
            wm.notify(`Cut ${cutText.length} chars to clipboard`, 'info', 'HR-Code 6.0');
          }
        };
        (menu.querySelector('#ctx-ed-copy') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const ta = winFrame.querySelector('#ed-code') as HTMLTextAreaElement | null;
          const copied = ta ? ClipboardManager.copyFromEditor(ta, undefined, true) : ClipboardManager.copySelection();
          if (copied) {
            wm.notify(`Copied ${copied.length} chars to clipboard`, 'info', 'HR-Code 6.0');
          }
        };
        (menu.querySelector('#ctx-ed-paste') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const ta = winFrame.querySelector('#ed-code') as HTMLTextAreaElement | null;
          if (!ta) return;
          const pasted = ClipboardManager.pasteIntoEditor(ta);
          if (pasted) {
            if (typeof ta.oninput === 'function') {
              const ev = (typeof InputEvent === 'function' ? new InputEvent('input') : new Event('input')) as InputEvent;
              ta.oninput.call(ta, ev);
            }
            wm.notify(`Pasted ${pasted.length} chars from clipboard`, 'info', 'HR-Code 6.0');
          } else {
            wm.notify('Clipboard is empty', 'info', 'HR-Code 6.0');
          }
        };
        mountClampedMenu(e.clientX, e.clientY);
        return;
      }

      // 3. File Explorer Context Menu
      if (winFrame && winFrame.id === 'win-app-explorer') {
        const fileCard = (target.closest('.file-card') || target.closest('.ex-detail-row')) as HTMLElement | null;
        if (fileCard) fileCard.click();
        menu.innerHTML = `
          <div class="ctx-item bold" id="ctx-ex-open" style="padding:3px 16px;font-weight:bold;cursor:pointer;">Open / Launch</div>
          <div class="ctx-item" id="ctx-ex-edit" style="padding:3px 16px;cursor:pointer;">Edit in HR-Code 6.0</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-ex-view" style="padding:3px 16px;cursor:pointer;">Toggle Icons / Details View</div>
          <div class="ctx-item" id="ctx-ex-new" style="padding:3px 16px;cursor:pointer;">New File</div>
          <div class="ctx-item" id="ctx-ex-del" style="padding:3px 16px;color:#b91c1c;cursor:pointer;">Delete Selected File (Del)</div>
          <div class="ctx-item" id="ctx-ex-sync" style="padding:3px 16px;cursor:pointer;">Sync ExFAT Disk Cache</div>
        `;
        bindHoverHighlight(menu);
        (menu.querySelector('#ctx-ex-open') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          if (fileCard && typeof fileCard.ondblclick === 'function') fileCard.ondblclick.call(fileCard, new MouseEvent('dblclick'));
        };
        (menu.querySelector('#ctx-ex-edit') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Editor } }));
        };
        (menu.querySelector('#ctx-ex-view') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          (winFrame.querySelector('#ex-toggle-grid') as HTMLElement | null)?.click();
        };
        (menu.querySelector('#ctx-ex-new') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          (winFrame.querySelector('#ex-new-file') as HTMLElement | null)?.click();
        };
        (menu.querySelector('#ctx-ex-del') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const exCont = winFrame.querySelector('.explorer-container');
          const delHook = exCont ? EXPLORER_DELETE_HOOKS.get(exCont) : undefined;
          if (delHook) delHook();
        };
        (menu.querySelector('#ctx-ex-sync') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          (winFrame.querySelector('#ex-sync-disk') as HTMLElement | null)?.click();
        };
        mountClampedMenu(e.clientX, e.clientY);
        return;
      }

      // 4. Other Window Context Menu (CosmoBrowse, Terminal, etc.)
      if (winFrame) {
        const wId = winFrame.id.replace(/^win-/, '').replace(/^window-/, '');
        const targetWin = wm.getWindow(wId);
        const canMax = targetWin ? isWindowMaximizable(targetWin) : false;
        const hasPasteTarget =
          target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          (typeof document !== 'undefined' &&
            (document.activeElement?.tagName === 'INPUT' || document.activeElement?.tagName === 'TEXTAREA'));
        menu.innerHTML = `
          <div class="ctx-item bold" id="ctx-app-refresh" style="padding:3px 16px;font-weight:bold;cursor:pointer;">Refresh Window</div>
          <div class="ctx-item" id="ctx-app-cut"${hasPasteTarget ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${hasPasteTarget ? 'pointer' : 'default'};color:${hasPasteTarget ? '#000000' : '#94a3b8'};">Cut Selection (Ctrl+X)</div>
          <div class="ctx-item" id="ctx-app-copy" style="padding:3px 16px;cursor:pointer;">Copy Selection (Ctrl+C)</div>
          <div class="ctx-item" id="ctx-app-paste"${hasPasteTarget ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${hasPasteTarget ? 'pointer' : 'default'};color:${hasPasteTarget ? '#000000' : '#94a3b8'};">Paste (Ctrl+V)</div>
          <div class="ctx-item" id="ctx-app-max"${canMax ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${canMax ? 'pointer' : 'default'};color:${canMax ? '#000000' : '#94a3b8'};">Toggle Maximize</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-app-close" style="padding:3px 16px;cursor:pointer;">Close Window (Ctrl+W)</div>
        `;
        bindHoverHighlight(menu);
        (menu.querySelector('#ctx-app-refresh') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          (winFrame.querySelector('#bnav-reload') as HTMLElement | null)?.click();
          wm.focusWindow(wId);
        };
        (menu.querySelector('#ctx-app-cut') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const cutText = ClipboardManager.cutSelection();
          if (cutText) wm.notify(`Cut ${cutText.length} chars to clipboard`, 'info', 'Clipboard');
        };
        (menu.querySelector('#ctx-app-copy') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const copied = ClipboardManager.copySelection();
          wm.notify(
            copied ? `Copied ${copied.length} chars to system clipboard` : 'No active text selection to copy',
            'info',
            'Clipboard'
          );
        };
        (menu.querySelector('#ctx-app-paste') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          if (ClipboardManager.pasteSelection()) {
            wm.notify('Pasted from system clipboard', 'info', 'Clipboard');
          }
        };
        (menu.querySelector('#ctx-app-max') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const w = wm.getWindow(wId);
          if (!w || (!w.isMaximized && !isWindowMaximizable(w))) return;
          wm.toggleMaximize(wId);
        };
        (menu.querySelector('#ctx-app-close') as HTMLElement).onclick = () => { this.closeContextMenu(); wm.closeWindow(wId); };
        mountClampedMenu(e.clientX, e.clientY);
        return;
      }

      // 5. Desktop Shortcut Icon Context Menu
      if (desktopIcon) {
        this.deselectAll();
        desktopIcon.classList.add('selected');
        this.selectedIcons.add(desktopIcon);
        const appId = desktopIcon.getAttribute('data-app-id') || AppId.Browser;
        const matchedIconApp = (typeof window !== 'undefined' && Array.isArray(window.APPS) ? window.APPS : []).find(a => a.id === appId);
        const title = (desktopIcon.querySelector('.app-title')?.textContent || appId).trim();
        const safeTitle = escapeHtml(title);
        menu.innerHTML = `
          <div class="ctx-item bold" id="ctx-icon-open" style="padding:3px 16px;font-weight:bold;cursor:pointer;">Open ${safeTitle}</div>
          <div class="ctx-item" id="ctx-icon-edit" style="padding:3px 16px;cursor:pointer;">Edit in HR-Code 6.0</div>
          <div class="ctx-item" id="ctx-icon-loc" style="padding:3px 16px;cursor:pointer;">Open File Location</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          <div class="ctx-item" id="ctx-icon-copy" style="padding:3px 16px;cursor:pointer;">Copy Shortcut</div>
          <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
          ${!isBuiltInSystemApp(appId) ? `<div class="ctx-item" id="ctx-icon-uninstall" style="padding:3px 16px;color:#b91c1c;font-weight:bold;cursor:pointer;">Uninstall ${escapeHtml(title)}</div>` : ''}
          <div class="ctx-item" id="ctx-icon-programs" style="padding:3px 16px;cursor:pointer;">Add or Remove Programs...</div>
          <div class="ctx-item" id="ctx-icon-props" style="padding:3px 16px;cursor:pointer;">Properties</div>
        `;
        bindHoverHighlight(menu);
        (menu.querySelector('#ctx-icon-open') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId } }));
        };
        (menu.querySelector('#ctx-icon-edit') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          const cleanId = appId.replace(/^app-/, '');
          const srcPath = `/mnt/exfat/${cleanId}.hr`;
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Editor, args: [srcPath] } }));
        };
        const unEl = menu.querySelector('#ctx-icon-uninstall') as HTMLElement | null;
        if (unEl) {
          unEl.onclick = () => {
            this.closeContextMenu();
            confirmAndUninstallApp(appId, title, wm, { purgeData: true });
          };
        }
        (menu.querySelector('#ctx-icon-programs') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Programs } }));
        };
        (menu.querySelector('#ctx-icon-loc') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Explorer } }));
        };
        (menu.querySelector('#ctx-icon-copy') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          ClipboardManager.setText(matchedIconApp?.binaryPath || `/bin/${appId.replace(/^app-/, '')}.elf`);
          wm.notify(`Copied shortcut ${title} to clipboard`, 'info', 'Desktop');
        };
        (menu.querySelector('#ctx-icon-props') as HTMLElement).onclick = () => {
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Diagnostics } }));
        };
        mountClampedMenu(e.clientX, e.clientY);
        return;
      }

      // 6. Desktop Wallpaper Context Menu (with cascading Arrange Icons By & New submenus)
      menu.innerHTML = `
        <div class="ctx-item has-submenu" id="ctx-arrange-icons" style="position:relative;padding:3px 18px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;">
          <span id="ctx-arrange">Arrange Icons By</span><span style="font-size:8px;">▶</span>
          <div class="ctx-submenu" data-parent-id="ctx-arrange-icons" style="display:none;position:fixed;width:165px;background-color:#ffffff;border:1px solid #7f9db9;z-index:1000000;font-family:DejaVu Sans,sans-serif;font-size:11px;padding:2px;user-select:none;color:#000000;">
            <div class="ctx-item ctx-sub-item" id="ctx-arr-name" style="padding:4px 14px;cursor:pointer;color:#000000;">Name (A-Z)</div>
            <div class="ctx-item ctx-sub-item" id="ctx-arr-cat" style="padding:4px 14px;cursor:pointer;color:#000000;">Category / Type</div>
            <div class="ctx-item ctx-sub-item" id="ctx-arr-grid" style="padding:4px 14px;cursor:pointer;color:#000000;">Auto Arrange Grid</div>
          </div>
        </div>
        <div class="ctx-item" id="ctx-refresh" style="padding:3px 18px;cursor:pointer;">Refresh</div>
        <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
        <div class="ctx-item" id="ctx-paste" style="padding:3px 18px;cursor:pointer;">Paste</div>
        <div class="ctx-item" id="ctx-paste-shortcut" style="padding:3px 18px;cursor:pointer;">Paste Shortcut</div>
        <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
        <div class="ctx-item has-submenu" id="ctx-new-item" style="position:relative;padding:3px 18px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;">
          <span id="ctx-new">New</span><span style="font-size:8px;">▶</span>
          <div class="ctx-submenu" data-parent-id="ctx-new-item" style="display:none;position:fixed;width:185px;background-color:#ffffff;border:1px solid #7f9db9;z-index:1000000;font-family:DejaVu Sans,sans-serif;font-size:11px;padding:2px;user-select:none;color:#000000;">
            <div class="ctx-item ctx-sub-item" id="ctx-new-hr" style="padding:4px 14px;cursor:pointer;color:#000000;">HR-Lang Application (.hr)</div>
            <div class="ctx-item ctx-sub-item" id="ctx-new-folder" style="padding:4px 14px;cursor:pointer;color:#000000;">Folder</div>
            <div class="ctx-item ctx-sub-item" id="ctx-new-txt" style="padding:4px 14px;cursor:pointer;color:#000000;">Text Document (.txt)</div>
            <div class="ctx-item ctx-sub-item" id="ctx-new-bmp" style="padding:4px 14px;cursor:pointer;color:#000000;">Bitmap Image (.bmp)</div>
          </div>
        </div>
        <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
        <div class="ctx-item bold" id="ctx-properties" style="padding:3px 18px;font-weight:bold;cursor:pointer;">Properties</div>
      `;
      bindHoverHighlight(menu);

      const hideAllSubmenus = (): void => {
        menu.querySelectorAll('.ctx-submenu').forEach(node => {
          const subEl = node as HTMLElement;
          subEl.style.display = 'none';
          if (subEl.id === 'desktop-context-submenu') {
            subEl.removeAttribute('id');
          }
        });
      };

      const openParentSubmenu = (parentRow: HTMLElement): void => {
        menu.querySelectorAll('.ctx-submenu').forEach(node => {
          const subEl = node as HTMLElement;
          if (subEl.parentElement !== parentRow) {
            subEl.style.display = 'none';
            if (subEl.id === 'desktop-context-submenu') {
              subEl.removeAttribute('id');
            }
          }
        });
        const sub = parentRow.querySelector('.ctx-submenu') as HTMLElement | null;
        if (!sub) return;
        const rect = parentRow.getBoundingClientRect();
        const subW = parseInt(sub.style.width, 10) || 170;
        const itemCount = sub.querySelectorAll('.ctx-sub-item').length || 3;
        const subH = itemCount * 24 + 10;
        const leftPos = (rect.right + subW <= vw - 4) ? rect.right - 2 : Math.max(4, Math.min(rect.left - subW, vw - subW - 4));
        const topPos = Math.max(4, Math.min(rect.top, Math.max(4, usableBottom - subH - 2)));
        sub.style.left = `${leftPos}px`;
        sub.style.top = `${topPos}px`;
        sub.style.display = 'block';
        sub.id = 'desktop-context-submenu';
        applySolidSurface(sub, '#ffffff');
      };

      const bindSubmenuParentRow = (
        parentRow: HTMLElement | null,
        actions: Array<{ id: string; onClick: () => void }>
      ): void => {
        if (!parentRow) return;
        const triggerSubmenu = (ev: MouseEvent) => {
          const tgt = ev.target as HTMLElement | null;
          if (tgt && typeof tgt.closest === 'function' && tgt.closest('.ctx-submenu')) {
            return;
          }
          ev.stopPropagation();
          openParentSubmenu(parentRow);
        };
        parentRow.addEventListener('mouseenter', triggerSubmenu);
        parentRow.addEventListener('mousedown', triggerSubmenu);
        parentRow.addEventListener('click', triggerSubmenu);
        for (const act of actions) {
          const btn = parentRow.querySelector(`#${act.id}`) as HTMLElement | null;
          if (btn) {
            btn.addEventListener('mousedown', (ev: MouseEvent) => {
              ev.stopPropagation();
            });
            btn.addEventListener('click', (ev: MouseEvent) => {
              ev.stopPropagation();
              AUDIO_ENGINE.playClick();
              this.closeContextMenu();
              act.onClick();
            });
          }
        }
      };

      const arrangeRow = menu.querySelector('#ctx-arrange-icons') as HTMLElement | null;
      bindSubmenuParentRow(arrangeRow, [
        { id: 'ctx-arr-name', onClick: () => arrangeDesktopIcons('name') },
        { id: 'ctx-arr-cat', onClick: () => arrangeDesktopIcons('category') },
        { id: 'ctx-arr-grid', onClick: () => arrangeDesktopIcons('grid') },
      ]);

      const refreshBtn = menu.querySelector('#ctx-refresh') as HTMLElement;
      if (refreshBtn) {
        refreshBtn.onmouseenter = hideAllSubmenus;
        refreshBtn.onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          arrangeDesktopIcons('grid');
        };
      }

      const pasteBtn = menu.querySelector('#ctx-paste') as HTMLElement;
      if (pasteBtn) {
        pasteBtn.onmouseenter = hideAllSubmenus;
        pasteBtn.onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          const clip = ClipboardManager.getText();
          if (!clip) {
            wm.notify('System clipboard is empty', 'info', 'Desktop');
            return;
          }
          if (window.__hros_vfs) {
            window.__hros_vfs.writeFile('/mnt/exfat/pasted_note.txt', clip);
          }
          wm.notify(`Pasted clipboard to C:\\pasted_note.txt (${clip.length} B)`, 'success', 'Desktop');
        };
      }

      const pasteScBtn = menu.querySelector('#ctx-paste-shortcut') as HTMLElement;
      if (pasteScBtn) {
        pasteScBtn.onmouseenter = hideAllSubmenus;
        pasteScBtn.onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          wm.notify('Created desktop shortcut on C:\\', 'success', 'Desktop');
        };
      }

      const newRow = menu.querySelector('#ctx-new-item') as HTMLElement | null;
      bindSubmenuParentRow(newRow, [
        { id: 'ctx-new-hr', onClick: () => window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Editor } })) },
        { id: 'ctx-new-folder', onClick: () => window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Explorer } })) },
        { id: 'ctx-new-txt', onClick: () => window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Editor } })) },
        { id: 'ctx-new-bmp', onClick: () => window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Paint } })) },
      ]);

      const propsBtn = menu.querySelector('#ctx-properties') as HTMLElement;
      if (propsBtn) {
        propsBtn.onmouseenter = hideAllSubmenus;
        propsBtn.onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeContextMenu();
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.DisplayProps } }));
        };
      }

      mountClampedMenu(e.clientX, e.clientY);
    };

    if (!BOUND_DOM_ELEMENTS.has(this.desktopAreaEl)) {
      BOUND_DOM_ELEMENTS.add(this.desktopAreaEl);
      this.desktopAreaEl.addEventListener('contextmenu', handleContextMenu);
    }
    const taskbarEl = typeof document !== 'undefined' ? document.getElementById('desktop-taskbar') : null;
    if (taskbarEl && !BOUND_DOM_ELEMENTS.has(taskbarEl)) {
      BOUND_DOM_ELEMENTS.add(taskbarEl);
      taskbarEl.addEventListener('contextmenu', handleContextMenu);
    }
  }

  private closeContextMenu(): void {
    document.getElementById('desktop-context-submenu')?.remove();
    if (this.contextMenuEl) {
      this.contextMenuEl.remove();
      this.contextMenuEl = null;
    }
    document.getElementById('desktop-context-menu')?.remove();
  }
}
