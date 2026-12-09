/**
 * HR-OS Bottom Taskbar, Quick Launch, System Tray & Start Menu Component
 * ======================================================================
 * Handles Cobalt Classic Start Menu, Quick Launch Show Desktop, & Bottom Taskbar:
 * - 100% opaque Cobalt Royal Blue (#245edb), Emerald (#3c9a2e), and Cerulean (#0f8ee9) surfaces
 * - Dynamic 2-column Start Menu driven from AppDefinition metadata
 * - Dynamic cascading "All Programs" flyout grouped by AppDefinition.category
 * - Quick Launch Show Desktop button (#quick-launch-show-desktop)
 * - Flush System Tray with Network, Volume, Tour, and live tabular Clock
 */

import { AppDefinition, AppId, ShellEvent, StartMenuSlot, ThemeChromeId, WindowManagerInterface, escapeHtml, hasInlineStyle } from '../core/types';
import { applySolidSurface } from '../core/surface';
import { getActiveThemeChromePalette } from '../core/theme';
import { SVG_ICONS, SvgCacheScope, scopeSvgMarkup } from './icons';
import { AUDIO_ENGINE } from '../core/audio';

export interface StartMenuSurfaceTheme {
  headerBg: string;
  headerBorderBottom: string;
  avatarBg: string;
  userTextShadow: string;
  leftBorderRight: string;
  rightBg: string;
  rightBorderLeft: string;
  rightDividerBg: string;
  rightBoldColor: string;
  footerBg: string;
  footerBorderTop: string;
  hoverBg: string;
  flyoutAccent: string;
  trayBorderLeft: string;
  trayBoxShadow: string;
  trayTextColor: string;
}

const COBALT_BLUE_START_THEME: StartMenuSurfaceTheme = {
  headerBg: '#246ee6',
  headerBorderBottom: '#e68a00',
  avatarBg: '#3980f4',
  userTextShadow: '1px 1px 1px #002766',
  leftBorderRight: '#9bbfe8',
  rightBg: '#d1e4f9',
  rightBorderLeft: '#95bdee',
  rightDividerBg: '#9bbfe8',
  rightBoldColor: '#0a246a',
  footerBg: '#3884e2',
  footerBorderTop: '#dcfcfe',
  hoverBg: '#316ac5',
  flyoutAccent: '#22c55e',
  trayBorderLeft: '1px solid #10428c',
  trayBoxShadow: 'inset 1px 0 0 #4cb5ff',
  trayTextColor: '#ffffff',
};

const START_MENU_SURFACE_THEMES: Readonly<Record<ThemeChromeId, StartMenuSurfaceTheme>> = {
  'cobalt-blue': COBALT_BLUE_START_THEME,
  'cobalt-sky': COBALT_BLUE_START_THEME,
  'cobalt-olive': {
    headerBg: '#637a3c',
    headerBorderBottom: '#c97a2b',
    avatarBg: '#7b944f',
    userTextShadow: '1px 1px 1px #2d3a17',
    leftBorderRight: '#b8c798',
    rightBg: '#eef2e1',
    rightBorderLeft: '#c2cfa6',
    rightDividerBg: '#b8c798',
    rightBoldColor: '#3b4d1f',
    footerBg: '#5c7237',
    footerBorderTop: '#d7e3be',
    hoverBg: '#738a4c',
    flyoutAccent: '#637a3c',
    trayBorderLeft: '1px solid #435427',
    trayBoxShadow: 'inset 1px 0 0 #9ab36c',
    trayTextColor: '#ffffff',
  },
  'cobalt-silver': {
    headerBg: '#808090',
    headerBorderBottom: '#e68a00',
    avatarBg: '#9898ac',
    userTextShadow: '1px 1px 1px #3b3b4a',
    leftBorderRight: '#b8b8c8',
    rightBg: '#e8e8f0',
    rightBorderLeft: '#c4c4d2',
    rightDividerBg: '#b8b8c8',
    rightBoldColor: '#2c2c3d',
    footerBg: '#78788c',
    footerBorderTop: '#e4e4ee',
    hoverBg: '#78788c',
    flyoutAccent: '#3c9a2e',
    trayBorderLeft: '1px solid #5c5c6c',
    trayBoxShadow: 'inset 1px 0 0 #d4d4e2',
    trayTextColor: '#ffffff',
  },
  'modern-dark': {
    headerBg: '#1e293b',
    headerBorderBottom: '#0284c7',
    avatarBg: '#0f172a',
    userTextShadow: '1px 1px 1px #020617',
    leftBorderRight: '#94a3b8',
    rightBg: '#e2e8f0',
    rightBorderLeft: '#cbd5e1',
    rightDividerBg: '#94a3b8',
    rightBoldColor: '#0f172a',
    footerBg: '#0f172a',
    footerBorderTop: '#334155',
    hoverBg: '#0284c7',
    flyoutAccent: '#0284c7',
    trayBorderLeft: '1px solid #334155',
    trayBoxShadow: 'none',
    trayTextColor: '#ffffff',
  },
  'classic-bevel': {
    headerBg: '#000080',
    headerBorderBottom: '#808080',
    avatarBg: '#000080',
    userTextShadow: 'none',
    leftBorderRight: '#808080',
    rightBg: '#c0c0c0',
    rightBorderLeft: '#ffffff',
    rightDividerBg: '#808080',
    rightBoldColor: '#000000',
    footerBg: '#c0c0c0',
    footerBorderTop: '#ffffff',
    hoverBg: '#000080',
    flyoutAccent: '#000000',
    trayBorderLeft: '1px solid #808080',
    trayBoxShadow: 'inset 1px 1px 0 #808080',
    trayTextColor: '#000000',
  },
  'classic-slate': {
    headerBg: '#000080',
    headerBorderBottom: '#808080',
    avatarBg: '#000080',
    userTextShadow: 'none',
    leftBorderRight: '#808080',
    rightBg: '#c0c0c0',
    rightBorderLeft: '#ffffff',
    rightDividerBg: '#808080',
    rightBoldColor: '#000000',
    footerBg: '#c0c0c0',
    footerBorderTop: '#ffffff',
    hoverBg: '#000080',
    flyoutAccent: '#000000',
    trayBorderLeft: '1px solid #808080',
    trayBoxShadow: 'inset 1px 1px 0 #808080',
    trayTextColor: '#000000',
  },
  'high-contrast': {
    headerBg: '#0000aa',
    headerBorderBottom: '#ffff00',
    avatarBg: '#000000',
    userTextShadow: 'none',
    leftBorderRight: '#808080',
    rightBg: '#e5e7eb',
    rightBorderLeft: '#808080',
    rightDividerBg: '#808080',
    rightBoldColor: '#000080',
    footerBg: '#000000',
    footerBorderTop: '#ffffff',
    hoverBg: '#0000aa',
    flyoutAccent: '#005050',
    trayBorderLeft: '1px solid #ffffff',
    trayBoxShadow: 'none',
    trayTextColor: '#ffffff',
  },
};

export function getStartMenuSurfaceTheme(themeId?: ThemeChromeId): StartMenuSurfaceTheme {
  const id = themeId || getActiveThemeChromePalette().id;
  return START_MENU_SURFACE_THEMES[id] || COBALT_BLUE_START_THEME;
}

function resolveAppsList(apps?: AppDefinition[]): AppDefinition[] {
  if (apps && apps.length > 0) return apps;
  if (typeof window !== 'undefined' && Array.isArray(window.APPS)) {
    return window.APPS as AppDefinition[];
  }
  return [];
}

function renderPinnedItemHtml(app: AppDefinition): string {
  const label = escapeHtml(app.startMenuLabel || app.name);
  const sublabel = escapeHtml(app.startMenuSublabel || app.subtitle);
  const startIcon = scopeSvgMarkup(app.iconSvg, SvgCacheScope.StartMenu);
  return `
    <div class="start-item" data-app-id="${escapeHtml(app.id)}" style="display:flex;align-items:center;gap:8px;padding:2px 4px;height:36px;border-radius:0;cursor:pointer;box-sizing:border-box;">
      <div class="start-item-icon" style="width:28px;height:28px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${startIcon}</div>
      <div class="start-item-text" style="display:flex;flex-direction:column;line-height:1.15;">
        <div class="start-item-title bold" style="font-weight:bold;font-size:11px;color:#000000;">${label}</div>
        <div class="start-item-sub" style="font-size:9.5px;color:#666666;">${sublabel}</div>
      </div>
    </div>`;
}

function renderFrequentItemHtml(app: AppDefinition): string {
  const label = escapeHtml(app.startMenuLabel || app.name);
  const startIcon = scopeSvgMarkup(app.iconSvg, SvgCacheScope.StartMenu);
  return `
    <div class="start-item" data-app-id="${escapeHtml(app.id)}" style="display:flex;align-items:center;gap:8px;padding:1px 4px;height:31px;border-radius:0;cursor:pointer;box-sizing:border-box;">
      <div class="start-item-icon" style="width:28px;height:28px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${startIcon}</div>
      <div class="start-item-title" style="font-size:11px;color:#000000;">${label}</div>
    </div>`;
}

function renderSystemRightItemHtml(app: AppDefinition): string {
  const label = escapeHtml(app.startMenuLabel || app.name);
  const startIcon = scopeSvgMarkup(app.iconSvg, SvgCacheScope.StartMenu);
  const isBold = Boolean(app.startMenuBold);
  const titleStyle = isBold
    ? 'font-weight:bold;font-size:11px;color:#0a246a;'
    : 'font-size:11px;color:#000000;';
  return `
    <div class="start-item" data-app-id="${escapeHtml(app.id)}" style="display:flex;align-items:center;gap:8px;padding:2px 6px;height:30px;border-radius:0;cursor:pointer;box-sizing:border-box;">
      <div style="width:24px;height:24px;display:flex;align-items:center;justify-content:center;flex-shrink:0;">${startIcon}</div>
      <div class="start-item-title${isBold ? ' bold' : ''}" style="${titleStyle}">${label}</div>
    </div>`;
}

export function renderStartMenuHtml(apps?: AppDefinition[]): string {
  const registry = resolveAppsList(apps);
  const pinnedApps = registry.filter(a => a.startMenuSlot === StartMenuSlot.PinnedLeft);
  const frequentApps = registry.filter(a => a.startMenuSlot === StartMenuSlot.FrequentLeft);
  const systemRightApps = registry.filter(a => a.startMenuSlot === StartMenuSlot.SystemRight);
  const boldRightApps = systemRightApps.filter(a => a.startMenuBold);
  const regularRightApps = systemRightApps.filter(a => !a.startMenuBold);
  const footerPowerApps = registry.filter(a => a.startMenuSlot === StartMenuSlot.FooterPower);

  const pinnedHtml = pinnedApps.map(renderPinnedItemHtml).join('');
  const frequentHtml = frequentApps.map(renderFrequentItemHtml).join('');
  const boldRightHtml = boldRightApps.map(renderSystemRightItemHtml).join('');
  const regularRightHtml = regularRightApps.map(renderSystemRightItemHtml).join('');
  const rightDivider = boldRightApps.length > 0 && regularRightApps.length > 0
    ? '<div class="start-right-divider" style="height:1px;background-color:#9bbfe8;margin:4px 4px;"></div>'
    : '';

  const powerButtonsHtml = footerPowerApps.map(app => {
    const labelHtml = escapeHtml(app.startMenuLabel || app.name);
    return `
      <div class="start-footer-btn" data-app-id="${escapeHtml(app.id)}" id="start-btn-turnoff" style="display:flex;align-items:center;gap:6px;color:#ffffff;font-size:11px;cursor:pointer;white-space:nowrap;flex-shrink:0;">
        <div style="width:22px;height:22px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpPowerTurnoff}</div>
        <span style="color:#ffffff;">${labelHtml}</span>
      </div>`;
  }).join('');

  return `
      <!-- User Profile Header -->
      <div class="start-header" style="height:58px;background-color:#246ee6;padding:6px 8px 6px 7px;display:flex;align-items:center;gap:10px;border-bottom:2px solid #e68a00;box-sizing:border-box;">
        <div class="user-avatar-frame" style="width:44px;height:44px;border:2px solid #ffffff;border-radius:3px;overflow:hidden;display:flex;align-items:center;justify-content:center;flex-shrink:0;background-color:#3980f4;color:#ffffff;font-family:DejaVu Sans,sans-serif;font-weight:bold;font-size:14px;">
          ${SVG_ICONS.xpChessAvatar}
        </div>
        <div class="user-name" style="color:#ffffff;font-weight:bold;font-size:14px;font-family:DejaVu Sans,sans-serif;text-shadow:1px 1px 1px #002766;margin-top:0;">
          CosmoPilot
        </div>
      </div>

      <!-- 2-Column Main Content -->
      <div class="start-columns" style="height:336px;display:flex;background-color:#ffffff;overflow:hidden;box-sizing:border-box;">
        <!-- Left Column: Pinned & Frequent Apps -->
        <div class="start-col-left" style="width:190px;flex:0 0 190px;background-color:#ffffff;padding:4px 6px;display:flex;flex-direction:column;border-right:1px solid #9bbfe8;box-sizing:border-box;">
          <div style="display:flex;flex-direction:column;gap:1px;">
            ${pinnedHtml}
          </div>
          <div style="height:1px;background-color:#d1d5db;margin:3px 2px;"></div>
          <div id="start-menu-app-list" style="display:flex;flex-direction:column;gap:1px;flex:1;overflow-y:hidden;">
            ${frequentHtml}
          </div>
          <div style="height:1px;background-color:#d1d5db;margin:2px 2px;"></div>
          <div class="start-item" id="start-item-all-programs" style="display:flex;align-items:center;justify-content:center;gap:8px;padding:2px 10px;height:26px;border-radius:0;cursor:pointer;font-weight:bold;box-sizing:border-box;">
            <span style="font-size:11px;color:#000000;font-family:DejaVu Sans,sans-serif;">All Programs</span>
            <span style="color:#22c55e;font-size:12px;">▶</span>
          </div>
        </div>

        <!-- Right Column: System Destinations -->
        <div class="start-col-right" style="width:190px;flex:0 0 190px;background-color:#d1e4f9;padding:4px 6px;display:flex;flex-direction:column;gap:0px;box-sizing:border-box;border-left:1px solid #95bdee;">
          ${boldRightHtml}
          ${rightDivider}
          ${regularRightHtml}
        </div>
      </div>

      <!-- Footer Bar -->
      <div class="start-footer" style="height:42px;background-color:#3884e2;border-top:1px solid #dcfcfe;border-radius:0;display:flex;align-items:center;justify-content:flex-end;padding:0 12px;gap:12px;box-sizing:border-box;">
        <div class="start-footer-btn" id="start-btn-logoff" style="display:flex;align-items:center;gap:6px;color:#ffffff;font-size:11px;cursor:pointer;white-space:nowrap;flex-shrink:0;">
          <div style="width:22px;height:22px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.xpKeyLogoff}</div>
          <span style="color:#ffffff;"><u>L</u>og Off</span>
        </div>
        ${powerButtonsHtml}
      </div>
  `;
}

if (typeof window !== 'undefined') {
  window.renderStartMenuHtml = renderStartMenuHtml;
}

export class TaskbarComponent {
  private taskbarEl: HTMLElement | null;
  private startMenuBtn: HTMLElement | null;
  private startMenuPopup: HTMLElement | null;
  private startMenuAppList: HTMLElement | null;
  private clockEl: HTMLElement | null;
  private trayEl: HTMLElement | null;
  private balloonEl: HTMLElement | null = null;
  private allProgramsFlyout: HTMLElement | null = null;

  constructor() {
    this.taskbarEl = document.getElementById('desktop-taskbar');
    this.startMenuBtn = document.getElementById('start-menu-btn');
    this.startMenuPopup = document.getElementById('start-menu-popup');
    this.startMenuAppList = document.getElementById('start-menu-app-list');
    this.clockEl = document.getElementById('taskbar-clock');
    this.trayEl = document.getElementById('taskbar-system-tray');
  }

  public initialize(apps: AppDefinition[], wm: WindowManagerInterface): void {
    if (!this.taskbarEl) this.taskbarEl = document.getElementById('desktop-taskbar');
    if (!this.startMenuBtn) this.startMenuBtn = document.getElementById('start-menu-btn');
    if (!this.startMenuPopup) this.startMenuPopup = document.getElementById('start-menu-popup');
    if (!this.startMenuAppList) this.startMenuAppList = document.getElementById('start-menu-app-list');
    if (!this.clockEl) this.clockEl = document.getElementById('taskbar-clock');
    if (!this.trayEl) this.trayEl = document.getElementById('taskbar-system-tray');

    const palette = getActiveThemeChromePalette();
    if (this.taskbarEl) applySolidSurface(this.taskbarEl, palette.taskbar);
    if (this.startMenuBtn) applySolidSurface(this.startMenuBtn, palette.startButton);
    if (this.trayEl) applySolidSurface(this.trayEl, palette.tray);

    this.setupQuickLaunch(wm);
    this.setupStartMenu(apps, wm);
    this.setupSystemTray(apps, wm);
    this.startClock();

    window.showXpBalloon = (title?: string, message?: string) => {
      this.showBalloon(
        title || 'Cosmic Tour & Guide',
        message || 'To explore cosmic desktop features and applications,<br>click here. To take the tour later, open the Start menu<br>and choose Cosmic Tour & Guide.',
        apps,
        wm
      );
    };

    window.hideXpBalloon = () => {
      this.hideBalloon();
    };
  }

  private setupQuickLaunch(wm: WindowManagerInterface): void {
    if (!this.taskbarEl || typeof document === 'undefined') return;
    let qlBtn = document.getElementById('quick-launch-show-desktop') as HTMLElement | null;
    if (!qlBtn && typeof document.createElement === 'function' && typeof this.taskbarEl.insertBefore === 'function') {
      qlBtn = document.createElement('button');
      qlBtn.id = 'quick-launch-show-desktop';
      qlBtn.title = 'Show Desktop (Win+D)';
      qlBtn.style.cssText =
        'width:22px;height:22px;margin:0 2px;padding:0;border:1px solid transparent;border-radius:3px;background:transparent;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex-shrink:0;';
      qlBtn.innerHTML = SVG_ICONS.showDesktop;
      const tabsEl = document.getElementById('taskbar-window-tabs');
      if (tabsEl && tabsEl.parentNode === this.taskbarEl) {
        this.taskbarEl.insertBefore(qlBtn, tabsEl);
      } else if (typeof this.taskbarEl.appendChild === 'function') {
        this.taskbarEl.appendChild(qlBtn);
      }
    }
    if (qlBtn) {
      if (!qlBtn.innerHTML.trim()) qlBtn.innerHTML = SVG_ICONS.showDesktop;
      qlBtn.onmouseenter = () => {
        if (hasInlineStyle(qlBtn)) qlBtn.style.borderColor = '#6ca6ff';
      };
      qlBtn.onmouseleave = () => {
        if (hasInlineStyle(qlBtn)) qlBtn.style.borderColor = 'transparent';
      };
      let downHandled = false;
      qlBtn.onmousedown = e => {
        if (typeof e.button === 'number' && e.button !== 0) return;
        e.stopPropagation();
        downHandled = true;
        AUDIO_ENGINE.playClick();
        wm.toggleShowDesktop?.();
      };
      qlBtn.onclick = e => {
        e.stopPropagation();
        if (downHandled) {
          downHandled = false;
          return;
        }
        AUDIO_ENGINE.playClick();
        wm.toggleShowDesktop?.();
      };
    }
  }

  private applySystemTrayTheme(): void {
    if (!this.trayEl) return;
    const palette = getActiveThemeChromePalette();
    const smTheme = getStartMenuSurfaceTheme(palette.id);
    applySolidSurface(this.trayEl, palette.tray);
    if (hasInlineStyle(this.trayEl)) {
      this.trayEl.style.height = '100%';
      this.trayEl.style.marginLeft = 'auto';
      this.trayEl.style.flex = '0 0 auto';
      this.trayEl.style.padding = '0 10px 0 8px';
      this.trayEl.style.gap = '6px';
      this.trayEl.style.borderLeft = smTheme.trayBorderLeft;
      this.trayEl.style.boxShadow = smTheme.trayBoxShadow;
    }
    if (this.clockEl && hasInlineStyle(this.clockEl)) {
      this.clockEl.style.color = smTheme.trayTextColor;
    }
  }

  public setupSystemTray(apps: AppDefinition[], wm: WindowManagerInterface): void {
    if (!this.trayEl) return;
    this.applySystemTrayTheme();

    const netApp = apps.find(a => a.id === AppId.NetworkStatus);
    const volApp = apps.find(a => a.id === AppId.Volume);
    const extraTrayApplets = apps.filter(
      a =>
        a.id !== AppId.DateTime &&
        a.id !== AppId.Help &&
        a.id !== AppId.NetworkStatus &&
        a.id !== AppId.Volume &&
        (a.startMenuSlot === StartMenuSlot.TrayApplet || Boolean(a.trayBadgeHtml))
    );
    const extraHtml = extraTrayApplets
      .map(
        app =>
          `<div data-app-id="${escapeHtml(app.id)}" data-tray-badge="1" class="tray-icon" title="${escapeHtml(app.name)}" style="width:16px;height:16px;cursor:pointer;display:flex;align-items:center;justify-content:center;">${app.trayBadgeHtml || scopeSvgMarkup(app.iconSvg, SvgCacheScope.Taskbar)}</div>`
      )
      .join('');

    this.trayEl.innerHTML = `
      <div data-app-id="${AppId.NetworkStatus}" data-tray-badge="1" class="tray-icon" title="${escapeHtml(netApp?.name || 'Network Connections')}" style="width:16px;height:16px;cursor:pointer;display:flex;align-items:center;justify-content:center;">
        ${SVG_ICONS.xpNetworkOffline}
      </div>
      <div data-app-id="${AppId.Volume}" data-tray-badge="1" class="tray-icon" title="${escapeHtml(volApp?.name || 'Volume Control')}" style="width:16px;height:16px;cursor:pointer;display:flex;align-items:center;justify-content:center;">
        ${SVG_ICONS.xpVolume}
      </div>
      <div id="tray-tour-icon" data-tray-badge="1" class="tray-icon" title="Cosmic Tour &amp; Guide" style="width:16px;height:16px;cursor:pointer;display:flex;align-items:center;justify-content:center;">
        ${SVG_ICONS.xpTourTray}
      </div>
      ${extraHtml}
      <div id="taskbar-clock" data-app-id="${AppId.DateTime}" title="Click to open Date and Time Properties" style="font-family:DejaVu Sans,sans-serif;font-size:11px;color:#ffffff;margin-left:4px;font-weight:normal;cursor:pointer;min-width:70px;text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;">--:--:--</div>
    `;
    this.clockEl = document.getElementById('taskbar-clock');

    const tourIcon = document.getElementById('tray-tour-icon');
    if (tourIcon) {
      tourIcon.onclick = () => {
        if (this.balloonEl) {
          this.hideBalloon();
        } else {
          this.showBalloon(
            'Cosmic Tour & Guide',
            'To explore cosmic desktop features and applications,<br>click here. To take the tour later, open the Start menu<br>and choose Cosmic Tour & Guide.',
            apps,
            wm
          );
        }
      };
    }

    this.trayEl.querySelectorAll('[data-app-id]').forEach(el => {
      const item = el as HTMLElement;
      const appId = item.getAttribute('data-app-id');
      if (!appId) return;
      const app = apps.find(a => a.id === appId);
      if (app) {
        item.onclick = () => {
          app.launch(wm);
        };
      }
    });
  }

  public showBalloon(title: string, message: string, apps: AppDefinition[], wm: WindowManagerInterface): void {
    this.hideBalloon();

    const balloon = document.createElement('div');
    balloon.className = 'xp-balloon';
    balloon.id = 'xp-speech-balloon';
    balloon.style.cssText =
      'position:fixed;right:12px;bottom:38px;width:254px;z-index:1000004;' +
      'background-color:#ffffe1;border:1px solid #1e293b;border-radius:6px;' +
      'padding:8px 10px;box-sizing:border-box;color:#000000;user-select:none;';
    applySolidSurface(balloon, '#ffffe1');
    const safeTitle = escapeHtml(title);
    const safeMsg = escapeHtml(message).replace(/&lt;br\s*\/?&gt;/gi, '<br>');
    balloon.innerHTML = `
      <div class="xp-balloon-header" style="display:flex;align-items:center;justify-content:space-between;height:16px;">
        <div style="display:flex;align-items:center;gap:4px;">
          <div style="width:14px;height:14px;display:flex;align-items:center;">${SVG_ICONS.xpInfo}</div>
          <span style="font-weight:bold;font-size:11px;color:#000000;font-family:DejaVu Sans,sans-serif;line-height:14px;">${safeTitle}</span>
        </div>
        <div class="xp-balloon-close" id="xp-balloon-close-btn" style="cursor:pointer;color:#989890;font-size:9px;width:16px;height:15px;border:1px solid #b4b4a6;border-radius:0;display:flex;align-items:center;justify-content:center;background-color:#ffffe1;line-height:1;box-sizing:border-box;">✕</div>
      </div>
      <div class="xp-balloon-body" style="font-size:11px;color:#000000;line-height:13px;font-family:DejaVu Sans,sans-serif;cursor:pointer;margin-top:7px;">
        ${safeMsg}
      </div>
    `;

    const closeBtn = balloon.querySelector('#xp-balloon-close-btn') as HTMLElement;
    if (closeBtn) {
      closeBtn.onclick = e => {
        e.stopPropagation();
        this.hideBalloon();
      };
    }

    const bodyEl = balloon.querySelector('.xp-balloon-body') as HTMLElement;
    if (bodyEl) {
      bodyEl.onclick = () => {
        this.hideBalloon();
        const helpApp = apps.find(a => a.id === AppId.Help);
        if (helpApp) helpApp.launch(wm);
      };
    }

    document.body.appendChild(balloon);
    this.balloonEl = balloon;
  }

  public hideBalloon(): void {
    if (this.balloonEl) {
      this.balloonEl.remove();
      this.balloonEl = null;
    }
    const existing = document.getElementById('xp-speech-balloon');
    if (existing) existing.remove();
  }

  private hideStartMenuPopup(): void {
    if (this.startMenuPopup) {
      this.startMenuPopup.classList.remove('open');
      this.startMenuPopup.style.left = '-3000px';
    }
    if (this.startMenuBtn) {
      this.startMenuBtn.classList.remove('active');
    }
  }

  private setupStartMenu(apps: AppDefinition[], wm: WindowManagerInterface): void {
    const startBtn = this.startMenuBtn;
    const startPopup = this.startMenuPopup;
    if (startBtn && startPopup) {
      let handledByMouseDown = false;
      const toggleStartMenu = (e: Event) => {
        if (typeof e.stopPropagation === 'function') e.stopPropagation();
        const isOpen = startPopup.classList.toggle('open');
        startPopup.style.left = isOpen ? '0px' : '-3000px';
        startBtn.classList.toggle('active', isOpen);
        if (isOpen) {
          AUDIO_ENGINE.playClick();
        } else {
          this.closeAllProgramsFlyout();
        }
      };
      startBtn.onmousedown = e => {
        if (typeof e.button === 'number' && e.button !== 0) return;
        handledByMouseDown = true;
        toggleStartMenu(e);
      };
      startBtn.onclick = e => {
        if (handledByMouseDown) {
          handledByMouseDown = false;
          if (typeof e.stopPropagation === 'function') e.stopPropagation();
          return;
        }
        toggleStartMenu(e);
      };

      document.addEventListener('click', (e: MouseEvent) => {
        if (handledByMouseDown) {
          handledByMouseDown = false;
          return;
        }
        const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
        if (e.clientX > 0 && e.clientX <= 90 && e.clientY >= vh - 32) {
          return;
        }
        const target = e.target as HTMLElement | null;
        if (
          target &&
          typeof target.closest === 'function' &&
          !startPopup.contains(target) &&
          !target.closest('#start-menu-btn') &&
          !target.closest('#xp-all-programs-flyout')
        ) {
          this.hideStartMenuPopup();
          this.closeAllProgramsFlyout();
        }
      });

      this.renderStartMenu(apps, wm);
    }
  }

  public renderStartMenu(apps: AppDefinition[], wm: WindowManagerInterface): void {
    if (!this.startMenuPopup) return;
    const palette = getActiveThemeChromePalette();
    const smTheme = getStartMenuSurfaceTheme(palette.id);
    if (this.taskbarEl) applySolidSurface(this.taskbarEl, palette.taskbar);
    if (this.startMenuBtn) applySolidSurface(this.startMenuBtn, palette.startButton);
    this.applySystemTrayTheme();
    this.startMenuPopup.style.display = 'block';
    this.startMenuPopup.style.visibility = 'visible';
    this.startMenuPopup.style.width = '380px';
    this.startMenuPopup.style.bottom = '30px';
    this.startMenuPopup.style.left =
      this.startMenuPopup.classList && this.startMenuPopup.classList.contains('open') ? '0px' : '-3000px';
    const isClassicMenu = palette.id === 'classic-bevel' || palette.id === 'classic-slate';
    this.startMenuPopup.style.borderRadius = isClassicMenu ? '0' : '6px 6px 0 0';
    this.startMenuPopup.style.border = isClassicMenu
      ? '2px outset #ffffff'
      : `2px solid ${palette.activeWindowFrame}`;
    if (isClassicMenu) {
      applySolidSurface(this.startMenuPopup, '#c0c0c0');
    }

    if (!this.startMenuPopup.querySelector('.start-header')) {
      this.startMenuPopup.innerHTML = renderStartMenuHtml(apps);
    }

    const headerEl = this.startMenuPopup.querySelector('.start-header') as HTMLElement | null;
    if (headerEl) {
      applySolidSurface(headerEl, smTheme.headerBg);
      if (hasInlineStyle(headerEl)) headerEl.style.borderBottom = `2px solid ${smTheme.headerBorderBottom}`;
    }
    const avatarEl = this.startMenuPopup.querySelector('.user-avatar-frame') as HTMLElement | null;
    if (avatarEl) applySolidSurface(avatarEl, smTheme.avatarBg);
    const userNameEl = this.startMenuPopup.querySelector('.user-name') as HTMLElement | null;
    if (userNameEl && hasInlineStyle(userNameEl)) userNameEl.style.textShadow = smTheme.userTextShadow;
    const colsEl = this.startMenuPopup.querySelector('.start-columns') as HTMLElement | null;
    if (colsEl) applySolidSurface(colsEl, isClassicMenu ? '#c0c0c0' : '#ffffff');
    const leftColEl = this.startMenuPopup.querySelector('.start-col-left') as HTMLElement | null;
    if (leftColEl) {
      applySolidSurface(leftColEl, isClassicMenu ? '#c0c0c0' : '#ffffff');
      if (hasInlineStyle(leftColEl)) leftColEl.style.borderRight = `1px solid ${smTheme.leftBorderRight}`;
    }
    const rightColEl = this.startMenuPopup.querySelector('.start-col-right') as HTMLElement | null;
    if (rightColEl) {
      applySolidSurface(rightColEl, smTheme.rightBg);
      if (hasInlineStyle(rightColEl)) rightColEl.style.borderLeft = `1px solid ${smTheme.rightBorderLeft}`;
      rightColEl.querySelectorAll('.start-item-title.bold').forEach(el => {
        if (hasInlineStyle(el)) el.style.color = smTheme.rightBoldColor;
      });
      const divEl = rightColEl.querySelector('.start-right-divider') as HTMLElement | null;
      if (divEl) applySolidSurface(divEl, smTheme.rightDividerBg);
    }
    const footerEl = this.startMenuPopup.querySelector('.start-footer') as HTMLElement | null;
    if (footerEl) {
      applySolidSurface(footerEl, smTheme.footerBg);
      if (hasInlineStyle(footerEl)) footerEl.style.borderTop = `1px solid ${smTheme.footerBorderTop}`;
      const footerFg = isClassicMenu ? '#000000' : '#ffffff';
      footerEl.querySelectorAll('.start-footer-btn, .start-footer-btn span').forEach(el => {
        if (hasInlineStyle(el)) el.style.color = footerFg;
      });
    }
    const allProgArrow = this.startMenuPopup.querySelector('#start-item-all-programs span:last-child') as HTMLElement | null;
    if (allProgArrow && hasInlineStyle(allProgArrow)) allProgArrow.style.color = smTheme.flyoutAccent;

    const closeStartMenu = () => {
      this.hideStartMenuPopup();
      this.closeAllProgramsFlyout();
    };

    this.startMenuPopup.querySelectorAll('.start-item, .start-footer-btn').forEach(el => {
      const item = el as HTMLElement;
      if (item.classList.contains('start-item')) {
        item.onmouseover = () => {
          const activeSm = getStartMenuSurfaceTheme();
          applySolidSurface(item, activeSm.hoverBg);
          const titles = item.querySelectorAll('.start-item-title, .start-item-sub');
          titles.forEach(t => ((t as HTMLElement).style.color = '#ffffff'));
        };
        item.onmouseout = () => {
          const activeSm = getStartMenuSurfaceTheme();
          const isRight = item.closest('.start-col-right');
          item.style.backgroundImage = '';
          item.style.backgroundColor = 'transparent';
          const title = item.querySelector('.start-item-title') as HTMLElement;
          const sub = item.querySelector('.start-item-sub') as HTMLElement;
          if (title) {
            title.style.color = isRight && title.classList.contains('bold') ? activeSm.rightBoldColor : '#000000';
          }
          if (sub) {
            sub.style.color = '#666666';
          }
        };
      }

      const appId = item.getAttribute('data-app-id');
      if (appId) {
        const app = apps.find(a => a.id === appId);
        item.onclick = () => {
          AUDIO_ENGINE.playClick();
          closeStartMenu();
          if (app) {
            app.launch(wm);
          } else {
            window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId } }));
          }
        };
      }
    });

    const allProgramsBtn = this.startMenuPopup.querySelector('#start-item-all-programs') as HTMLElement;
    if (allProgramsBtn) {
      allProgramsBtn.onmouseenter = () => {
        this.openAllProgramsFlyout(apps, wm);
      };
      allProgramsBtn.onclick = () => {
        this.openAllProgramsFlyout(apps, wm);
      };
    }

    const logoffBtn = this.startMenuPopup.querySelector('#start-btn-logoff') as HTMLElement;
    if (logoffBtn) {
      logoffBtn.onclick = () => {
        AUDIO_ENGINE.playDing();
        closeStartMenu();
        wm.notify('User Logged Off', 'info', 'HR-OS');
      };
    }
  }

  private openAllProgramsFlyout(apps: AppDefinition[], wm: WindowManagerInterface): void {
    this.closeAllProgramsFlyout();

    const smTheme = getStartMenuSurfaceTheme();
    const existingFlyout = document.getElementById('xp-all-programs-flyout') as HTMLElement | null;
    const isExisting = !!existingFlyout;
    const flyout: HTMLElement = existingFlyout || document.createElement('div');
    if (!isExisting) {
      flyout.id = 'xp-all-programs-flyout';
    }
    flyout.style.cssText = `
      position: absolute;
      left: 186px;
      bottom: 72px;
      width: 210px;
      background: #ffffff;
      background-color: #ffffff;
      border: 1px solid #7f9db9;
      border-left: 3px solid ${smTheme.flyoutAccent};
      box-shadow: none;
      z-index: 100002;
      font-family: DejaVu Sans, sans-serif;
      font-size: 11px;
      padding: 3px 0;
      user-select: none;
      display: block;
      visibility: visible;
      opacity: 1.0;
      isolation: isolate;
      box-sizing: border-box;
    `;
    applySolidSurface(flyout, '#ffffff');

    const programApps = apps.filter(
      a => a.startMenuSlot !== StartMenuSlot.TrayApplet && a.startMenuSlot !== StartMenuSlot.FooterPower
    );
    const categories = Array.from(new Set(programApps.map(a => a.category)));
    const folderRowsHtml = categories
      .map(
        (cat, idx) => `
      <div class="flyout-item has-sub" data-category="${escapeHtml(cat)}" data-row-idx="${idx}" style="height:24px;padding:2px 10px;display:flex;align-items:center;justify-content:space-between;cursor:pointer;background-color:#ffffff;color:#000000;box-sizing:border-box;">
        <div style="display:flex;align-items:center;gap:8px;min-width:0;">
          <div style="width:18px;height:18px;display:flex;align-items:center;justify-content:center;flex-shrink:0;overflow:hidden;">
            ${scopeSvgMarkup(SVG_ICONS.xpFolder, SvgCacheScope.Flyout)}
          </div>
          <span style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(cat)}</span>
        </div>
        <span style="font-size:8px;flex-shrink:0;margin-left:6px;">▶</span>
      </div>
    `
      )
      .join('');

    const pinnedAndFrequent = programApps.filter(
      a => a.startMenuSlot === StartMenuSlot.PinnedLeft || a.startMenuSlot === StartMenuSlot.FrequentLeft
    );
    const directItemsHtml = pinnedAndFrequent
      .map(
        app => `
      <div class="flyout-item" data-app-id="${escapeHtml(app.id)}" style="height:24px;padding:2px 10px;display:flex;align-items:center;gap:8px;cursor:pointer;background-color:#ffffff;color:#000000;box-sizing:border-box;">
        <div style="width:18px;height:18px;display:flex;align-items:center;justify-content:center;flex-shrink:0;overflow:hidden;">${scopeSvgMarkup(app.iconSvg, SvgCacheScope.Flyout)}</div>
        <span style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(app.startMenuLabel || app.name)}</span>
      </div>
    `
      )
      .join('');

    flyout.innerHTML = `
      ${folderRowsHtml}
      <div style="height:1px;background-color:#e2e8f0;margin:3px 6px;"></div>
      ${directItemsHtml}
    `;

    let activeSubmenu: HTMLElement | null = null;

    flyout.querySelectorAll('.flyout-item').forEach(el => {
      const item = el as HTMLElement;
      const category = item.getAttribute('data-category');
      const appId = item.getAttribute('data-app-id');

      if (appId) {
        const app = apps.find(a => a.id === appId);
        item.onmouseenter = () => {
          applySolidSurface(item, smTheme.hoverBg);
          item.style.color = '#ffffff';
        };
        item.onmouseleave = () => {
          item.style.backgroundImage = '';
          item.style.backgroundColor = 'transparent';
          item.style.color = '#000000';
        };
        item.onclick = () => {
          AUDIO_ENGINE.playClick();
          this.closeAllProgramsFlyout();
          this.hideStartMenuPopup();
          if (app) {
            app.launch(wm);
          } else {
            window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId } }));
          }
        };
      } else if (category) {
        const rowIdx = parseInt(item.getAttribute('data-row-idx') || '0', 10);
        const catApps = programApps.filter(a => a.category === category);
        const openCategorySubmenu = () => {
          if (activeSubmenu) {
            activeSubmenu.remove();
            activeSubmenu = null;
          }
          flyout.querySelectorAll('.flyout-item.has-sub').forEach(other => {
            const o = other as HTMLElement;
            o.style.backgroundImage = '';
            o.style.backgroundColor = 'transparent';
            o.style.color = '#000000';
          });
          applySolidSurface(item, smTheme.hoverBg);
          item.style.color = '#ffffff';

          const submenu = document.createElement('div');
          submenu.className = 'xp-all-programs-submenu';
          const subTop = typeof item.offsetTop === 'number' && item.offsetTop > 0 ? item.offsetTop - 1 : rowIdx * 24;
          submenu.style.cssText = `
            position: absolute;
            left: 204px;
            top: ${subTop}px;
            width: 190px;
            background: #ffffff;
            background-color: #ffffff;
            border: 1px solid #7f9db9;
            border-left: 3px solid ${smTheme.flyoutAccent};
            box-shadow: none;
            z-index: 100003;
            font-family: DejaVu Sans, sans-serif;
            font-size: 11px;
            padding: 3px 0;
            opacity: 1.0;
            isolation: isolate;
            box-sizing: border-box;
          `;
          applySolidSurface(submenu, '#ffffff');
          submenu.innerHTML = catApps
            .map(
              subApp => `
            <div class="sub-item" data-app-id="${escapeHtml(subApp.id)}" style="height:24px;padding:2px 10px;display:flex;align-items:center;gap:8px;cursor:pointer;background-color:#ffffff;color:#000000;box-sizing:border-box;">
              <div style="width:18px;height:18px;display:flex;align-items:center;justify-content:center;flex-shrink:0;overflow:hidden;">${scopeSvgMarkup(subApp.iconSvg, SvgCacheScope.Flyout)}</div>
              <span style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(subApp.startMenuLabel || subApp.name)}</span>
            </div>
          `
            )
            .join('');

          submenu.querySelectorAll('.sub-item').forEach(subEl => {
            const sub = subEl as HTMLElement;
            const subAppId = sub.getAttribute('data-app-id');
            const subApp = apps.find(a => a.id === subAppId);
            sub.onmouseenter = () => {
              applySolidSurface(sub, smTheme.hoverBg);
              sub.style.color = '#ffffff';
            };
            sub.onmouseleave = () => {
              sub.style.backgroundImage = '';
              sub.style.backgroundColor = 'transparent';
              sub.style.color = '#000000';
            };
            sub.onclick = () => {
              AUDIO_ENGINE.playClick();
              this.closeAllProgramsFlyout();
              this.hideStartMenuPopup();
              if (subApp) {
                subApp.launch(wm);
              } else if (subAppId) {
                window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: subAppId } }));
              }
            };
          });

          flyout.appendChild(submenu);
          activeSubmenu = submenu;
        };
        item.onmouseenter = openCategorySubmenu;
        item.onclick = (e: MouseEvent) => {
          e.stopPropagation();
          openCategorySubmenu();
        };
      }
    });

    if (!isExisting) {
      document.body.appendChild(flyout);
    }
    this.allProgramsFlyout = flyout;
  }

  private closeAllProgramsFlyout(): void {
    const resetFlyoutDom = (el: HTMLElement | null): void => {
      if (!el) return;
      el.style.left = '-3000px';
      if (typeof el.querySelectorAll === 'function') {
        el.querySelectorAll('.xp-all-programs-submenu').forEach(sub => sub.remove());
        el.querySelectorAll('.flyout-item').forEach(row => {
          const r = row as HTMLElement;
          if (hasInlineStyle(r)) {
            r.style.backgroundImage = '';
            r.style.backgroundColor = 'transparent';
            r.style.color = '#000000';
          }
        });
      }
    };
    resetFlyoutDom(this.allProgramsFlyout);
    this.allProgramsFlyout = null;
    resetFlyoutDom(document.getElementById('xp-all-programs-flyout'));
  }

  private startClock(): void {
    const updateTime = () => {
      const rawNow = new Date();
      const tzOffset = typeof window !== 'undefined' ? window.__hros_tz_offset : undefined;
      const now =
        typeof tzOffset === 'number'
          ? new Date(rawNow.getTime() + rawNow.getTimezoneOffset() * 60000 + tzOffset * 3600000)
          : rawNow;
      const isEpochZero = now.getFullYear() <= 1970 && now.getHours() === 0;
      const hours = isEpochZero ? 10 : now.getHours();
      const mins = isEpochZero ? (31 + now.getMinutes()) % 60 : now.getMinutes();
      const ampm = hours >= 12 ? 'PM' : 'AM';
      const h12 = hours % 12 || 12;
      const mStr = mins.toString().padStart(2, '0');
      const timeStr = `${h12}:${mStr} ${ampm}`;

      if (this.clockEl && this.clockEl.textContent !== timeStr) {
        this.clockEl.textContent = timeStr;
      }
      const dashClock = document.getElementById('dash-system-clock');
      if (dashClock && dashClock.textContent !== timeStr) {
        dashClock.textContent = timeStr;
      }
    };
    const CLOCK_REFRESH_INTERVAL_MS = 15_000;
    updateTime();
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('hr:timezone-change', updateTime);
    }
    setInterval(updateTime, CLOCK_REFRESH_INTERVAL_MS);
  }
}
