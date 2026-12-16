/**
 * HR-OS Desktop Shell — Theming System & Engine
 * =============================================
 * Provides dynamic runtime theme switching, stylesheet variables management,
 * wallpaper management, and persistence across sessions.
 */

import { applySolidSurface, bgrSolidPngDataUri, createSolidPngCssMapProxy } from './surface';
import {
  hasInlineStyle,
  isThemeChromeId,
  normalizeThemeChromeId,
  normalizeThemeName,
  ThemeChromeId,
  ThemeName,
} from './types';
import { SVG_ICONS } from '../ui/icons';

export { ThemeName, ThemeChromeId, isThemeChromeId, normalizeThemeChromeId, normalizeThemeName };

export interface ThemeChromePalette {
  id: ThemeChromeId;
  taskbar: string;
  taskbarBorderTop: string;
  startButton: string;
  tray: string;
  activeTab: string;
  inactiveTab: string;
  activeWindowFrame: string;
  activeWindowHeader: string;
  inactiveWindowFrame: string;
  inactiveWindowHeader: string;
  activeBorder: string;
  activeBorderTop: string;
  inactiveBorder: string;
  inactiveBorderTop: string;
  activeBtnBg: string;
  activeCloseBg: string;
  inactiveBtnBg: string;
  inactiveCloseBg: string;
}

const COBALT_BLUE_CHROME_PALETTE: ThemeChromePalette = {
  id: 'cobalt-sky',
  taskbar: '#245edb',
  taskbarBorderTop: '#3e8ef7',
  startButton: '#3c9a2e',
  tray: '#0f8ee9',
  activeTab: '#1941a5',
  inactiveTab: '#3980f4',
  activeWindowFrame: '#0054e3',
  activeWindowHeader: '#0054e3',
  inactiveWindowFrame: '#7a96df',
  inactiveWindowHeader: '#7a96df',
  activeBorder: '#003c74',
  activeBorderTop: '#3d95ff',
  inactiveBorder: '#5b73b8',
  inactiveBorderTop: '#9db4ec',
  activeBtnBg: '#2267ec',
  activeCloseBg: '#e04328',
  inactiveBtnBg: '#8ba4e2',
  inactiveCloseBg: '#c9786d',
};

export const THEME_CHROME_PALETTES: Readonly<Record<ThemeChromeId, ThemeChromePalette>> = {
  'cobalt-blue': { ...COBALT_BLUE_CHROME_PALETTE, id: 'cobalt-blue' },
  'cobalt-sky': COBALT_BLUE_CHROME_PALETTE,
  'cobalt-silver': {
    id: 'cobalt-silver',
    taskbar: '#b0b0c0',
    taskbarBorderTop: '#dcdce8',
    startButton: '#3c9a2e',
    tray: '#9898ac',
    activeTab: '#78788c',
    inactiveTab: '#9e9eb2',
    activeWindowFrame: '#808090',
    activeWindowHeader: '#808090',
    inactiveWindowFrame: '#b4b4c4',
    inactiveWindowHeader: '#b4b4c4',
    activeBorder: '#5c5c6c',
    activeBorderTop: '#d0d0de',
    inactiveBorder: '#8c8c9c',
    inactiveBorderTop: '#dcdce8',
    activeBtnBg: '#8c8ca0',
    activeCloseBg: '#d94830',
    inactiveBtnBg: '#b8b8c8',
    inactiveCloseBg: '#c4847a',
  },
  'cobalt-olive': {
    id: 'cobalt-olive',
    taskbar: '#738a4c',
    taskbarBorderTop: '#a4bc72',
    startButton: '#a85c24',
    tray: '#5e743b',
    activeTab: '#4f6330',
    inactiveTab: '#8ca65a',
    activeWindowFrame: '#637a3c',
    activeWindowHeader: '#637a3c',
    inactiveWindowFrame: '#9ab074',
    inactiveWindowHeader: '#9ab074',
    activeBorder: '#435427',
    activeBorderTop: '#a4bc72',
    inactiveBorder: '#6e824d',
    inactiveBorderTop: '#b6c992',
    activeBtnBg: '#738e46',
    activeCloseBg: '#d9482e',
    inactiveBtnBg: '#a2b680',
    inactiveCloseBg: '#c48070',
  },
  'modern-dark': {
    id: 'modern-dark',
    taskbar: '#0f172a',
    taskbarBorderTop: '#1e293b',
    startButton: '#0284c7',
    tray: '#1e293b',
    activeTab: '#0369a1',
    inactiveTab: '#1e293b',
    activeWindowFrame: '#1e293b',
    activeWindowHeader: '#1e293b',
    inactiveWindowFrame: '#0f172a',
    inactiveWindowHeader: '#0f172a',
    activeBorder: '#334155',
    activeBorderTop: '#38bdf8',
    inactiveBorder: '#1e293b',
    inactiveBorderTop: '#334155',
    activeBtnBg: '#334155',
    activeCloseBg: '#dc2626',
    inactiveBtnBg: '#1e293b',
    inactiveCloseBg: '#7f1d1d',
  },
  'classic-bevel': {
    id: 'classic-bevel',
    taskbar: '#c0c0c0',
    taskbarBorderTop: '#ffffff',
    startButton: '#c0c0c0',
    tray: '#c0c0c0',
    activeTab: '#d4d0c8',
    inactiveTab: '#c0c0c0',
    activeWindowFrame: '#000080',
    activeWindowHeader: '#000080',
    inactiveWindowFrame: '#808080',
    inactiveWindowHeader: '#808080',
    activeBorder: '#404040',
    activeBorderTop: '#dfdfdf',
    inactiveBorder: '#555555',
    inactiveBorderTop: '#d4d0c8',
    activeBtnBg: '#c0c0c0',
    activeCloseBg: '#c0c0c0',
    inactiveBtnBg: '#c0c0c0',
    inactiveCloseBg: '#c0c0c0',
  },
  'classic-slate': {
    id: 'classic-slate',
    taskbar: '#c0c0c0',
    taskbarBorderTop: '#ffffff',
    startButton: '#c0c0c0',
    tray: '#c0c0c0',
    activeTab: '#d4d0c8',
    inactiveTab: '#c0c0c0',
    activeWindowFrame: '#000080',
    activeWindowHeader: '#000080',
    inactiveWindowFrame: '#808080',
    inactiveWindowHeader: '#808080',
    activeBorder: '#404040',
    activeBorderTop: '#dfdfdf',
    inactiveBorder: '#555555',
    inactiveBorderTop: '#d4d0c8',
    activeBtnBg: '#c0c0c0',
    activeCloseBg: '#c0c0c0',
    inactiveBtnBg: '#c0c0c0',
    inactiveCloseBg: '#c0c0c0',
  },
  'high-contrast': {
    id: 'high-contrast',
    taskbar: '#000000',
    taskbarBorderTop: '#ffffff',
    startButton: '#005050',
    tray: '#141414',
    activeTab: '#0000aa',
    inactiveTab: '#262626',
    activeWindowFrame: '#0000aa',
    activeWindowHeader: '#0000aa',
    inactiveWindowFrame: '#404040',
    inactiveWindowHeader: '#404040',
    activeBorder: '#ffffff',
    activeBorderTop: '#ffff00',
    inactiveBorder: '#a0a0a0',
    inactiveBorderTop: '#a0a0a0',
    activeBtnBg: '#000080',
    activeCloseBg: '#aa0000',
    inactiveBtnBg: '#404040',
    inactiveCloseBg: '#662222',
  },
};

function mapChromeIdToThemeName(chromeId: ThemeChromeId): ThemeName {
  return normalizeThemeName(chromeId) || 'cobalt-blue';
}

export function isCobaltThemeId(chromeId: ThemeChromeId | string): boolean {
  return chromeId.startsWith('cobalt-');
}

function lightenHex(hex: string, delta: number): string {
  const s = hex.trim().replace(/^#/, '');
  if (s.length !== 6) return hex;
  const ch = (i: number) => Math.max(0, Math.min(255, (parseInt(s.slice(i, i + 2), 16) || 0) + delta));
  const hx = (v: number) => v.toString(16).padStart(2, '0');
  return `#${hx(ch(0))}${hx(ch(2))}${hx(ch(4))}`;
}

export function bindTaskbarTabHover(tabEl: HTMLElement | null | undefined): void {
  if (!tabEl) return;
  tabEl.onmouseenter = () => {
    const curPal = getActiveThemeChromePalette();
    const curAct = Boolean(tabEl.classList?.contains('active') && !tabEl.classList?.contains('minimized'));
    applySolidSurface(tabEl, lightenHex(curAct ? curPal.activeTab : curPal.inactiveTab, 18));
  };
  tabEl.onmouseleave = () => {
    const curPal = getActiveThemeChromePalette();
    const curAct = Boolean(tabEl.classList?.contains('active') && !tabEl.classList?.contains('minimized'));
    applySolidSurface(tabEl, curAct ? curPal.activeTab : curPal.inactiveTab);
  };
}

export function applyWindowChromeSurfaces(
  frameEl: HTMLElement | null | undefined,
  isWinActive: boolean,
  paletteArg?: ThemeChromePalette
): void {
  if (!frameEl) return;
  const palette = paletteArg || getActiveThemeChromePalette();
  const isMax = Boolean(
    frameEl.classList && typeof frameEl.classList.contains === 'function' && frameEl.classList.contains('maximized')
  );
  const isCobalt = isCobaltThemeId(palette.id);

  applySolidSurface(frameEl, isWinActive ? palette.activeWindowFrame : palette.inactiveWindowFrame);
  if (hasInlineStyle(frameEl)) {
    frameEl.style.border = `1px solid ${isWinActive ? palette.activeBorder : palette.inactiveBorder}`;
    frameEl.style.borderTop = `2px solid ${isWinActive ? palette.activeBorderTop : palette.inactiveBorderTop}`;
    frameEl.style.borderRadius = !isMax && isCobalt ? '6px 6px 0 0' : '0';
  }
  if (typeof frameEl.querySelector === 'function') {
    const headerEl = frameEl.querySelector('.window-header') as HTMLElement | null;
    if (headerEl) {
      applySolidSurface(headerEl, isWinActive ? palette.activeWindowHeader : palette.inactiveWindowHeader);
    }
    const stdBtnBg = isWinActive ? palette.activeBtnBg : palette.inactiveBtnBg;
    const stdBtnHover = lightenHex(stdBtnBg, 24);
    const closeBtnBg = isWinActive ? palette.activeCloseBg : palette.inactiveCloseBg;
    const closeBtnHover = lightenHex(closeBtnBg, 24);
    const btnBorder = isWinActive ? '#ffffff' : '#dce6fa';
    for (const sel of ['.win-btn-min', '.win-btn-max', '.win-btn-help']) {
      const btn = frameEl.querySelector(sel) as HTMLElement | null;
      if (btn) {
        applySolidSurface(btn, stdBtnBg);
        if (hasInlineStyle(btn)) btn.style.borderColor = btnBorder;
        btn.onmouseenter = () => applySolidSurface(btn, stdBtnHover);
        btn.onmouseleave = () => applySolidSurface(btn, stdBtnBg);
      }
    }
    const closeBtn = frameEl.querySelector('.win-btn-close') as HTMLElement | null;
    if (closeBtn) {
      applySolidSurface(closeBtn, closeBtnBg);
      if (hasInlineStyle(closeBtn)) closeBtn.style.borderColor = btnBorder;
      closeBtn.onmouseenter = () => applySolidSurface(closeBtn, closeBtnHover);
      closeBtn.onmouseleave = () => applySolidSurface(closeBtn, closeBtnBg);
    }
  }
}

export interface ThemeDefinition {
  id: ThemeName;
  name: string;
  category: string;
  description: string;
  taskbarColor: string;
  accentColor: string;
  windowBorder: string;
  isDefault?: boolean;
}

export const AVAILABLE_THEMES: ThemeDefinition[] = [
  {
    id: 'cobalt-blue',
    name: 'HR-OS Cobalt (Royal Blue)',
    category: 'HR-OS Cobalt',
    description: 'Cobalt Royal Blue style with sunlit rolling hills wallpaper and beveled frames',
    taskbarColor: '#245edb',
    accentColor: '#388e3c',
    windowBorder: '#0855dd',
    isDefault: true,
  },
  {
    id: 'cobalt-silver',
    name: 'HR-OS Cobalt (Silver)',
    category: 'HR-OS Cobalt',
    description: 'Refined metallic Silver style with brushed titanium accents',
    taskbarColor: '#b0b0c0',
    accentColor: '#708090',
    windowBorder: '#808090',
  },
  {
    id: 'cobalt-olive',
    name: 'HR-OS Cobalt (Olive Green)',
    category: 'HR-OS Cobalt',
    description: 'Earthy Olive Green scheme with warm natural tones',
    taskbarColor: '#738a4c',
    accentColor: '#8ca65a',
    windowBorder: '#637a3c',
  },
  {
    id: 'modern-dark',
    name: 'Modern Dark (HR-OS Slate)',
    category: 'Modern',
    description: 'Sleek dark slate theme with geometric grid accents and cyan highlights',
    taskbarColor: '#0f172a',
    accentColor: '#0284c7',
    windowBorder: '#334155',
  },
  {
    id: 'classic-bevel',
    name: 'HR-OS Classic (Beveled Gray)',
    category: 'Classic',
    description: 'Classic 3D beveled desktop with standard battleship gray controls',
    taskbarColor: '#c0c0c0',
    accentColor: '#008080',
    windowBorder: '#c0c0c0',
  },
];

export class ThemeManager {
  private currentTheme: ThemeName = 'cobalt-blue';
  private activeChromeId: ThemeChromeId = 'cobalt-blue';
  private storageKey = 'hros_theme_name';

  constructor() {
    this.currentTheme = 'cobalt-blue';
    this.activeChromeId = 'cobalt-blue';
  }

  public init(): void {
    let saved: string | null = null;
    try {
      if (typeof localStorage !== 'undefined') {
        saved = localStorage.getItem(this.storageKey);
      }
    } catch (err) {
      console.debug('[ThemeManager] Storage read skipped:', err);
    }

    const normalizedSaved = saved ? normalizeThemeChromeId(saved) : null;
    if (normalizedSaved) {
      this.activeChromeId = normalizedSaved;
      this.currentTheme = mapChromeIdToThemeName(normalizedSaved);
    } else {
      this.currentTheme = 'cobalt-blue';
      this.activeChromeId = 'cobalt-blue';
    }

    this.applyTheme(this.activeChromeId);
  }

  public getTheme(): ThemeName {
    return this.currentTheme;
  }

  public getActiveChromeId(): ThemeChromeId {
    return this.activeChromeId;
  }

  public getThemeDefinition(themeId?: ThemeName | ThemeChromeId | string): ThemeDefinition {
    const norm = themeId ? normalizeThemeName(String(themeId)) : null;
    const id = norm || this.currentTheme;
    return AVAILABLE_THEMES.find(t => t.id === id) || AVAILABLE_THEMES[0];
  }

  public getAvailableThemes(): ThemeDefinition[] {
    return [...AVAILABLE_THEMES];
  }

  public setTheme(themeName: ThemeName | ThemeChromeId | string): void {
    const normalized = normalizeThemeChromeId(String(themeName || ''));
    let resolvedChromeId: ThemeChromeId = 'cobalt-blue';
    if (normalized) {
      resolvedChromeId = normalized;
    } else {
      console.warn(`[ThemeManager] Unknown theme: ${themeName}, falling back to cobalt-blue`);
    }

    this.activeChromeId = resolvedChromeId;
    this.currentTheme = mapChromeIdToThemeName(resolvedChromeId);
    this.applyTheme(resolvedChromeId);

    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(this.storageKey, resolvedChromeId);
      }
    } catch (err) {
      console.debug('[ThemeManager] Storage write skipped:', err);
    }

    if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
      window.dispatchEvent(new CustomEvent('hr:theme-change', { detail: { theme: resolvedChromeId } }));
    }
  }

  public applyTheme(themeName: ThemeName | ThemeChromeId | string): void {
    const resolvedChromeId: ThemeChromeId = normalizeThemeChromeId(String(themeName || '')) || 'cobalt-blue';
    this.activeChromeId = resolvedChromeId;
    this.currentTheme = mapChromeIdToThemeName(resolvedChromeId);

    if (typeof document === 'undefined') return;

    if (document.body && typeof document.body.setAttribute === 'function') {
      document.body.setAttribute('data-theme', resolvedChromeId);
    }
    if (document.documentElement && typeof document.documentElement.setAttribute === 'function') {
      document.documentElement.setAttribute('data-theme', resolvedChromeId);
    }

    const palette = THEME_CHROME_PALETTES[resolvedChromeId];
    const isCobaltStyle = isCobaltThemeId(resolvedChromeId);

    if (typeof document.getElementById === 'function') {
      const taskbarEl = document.getElementById('desktop-taskbar');
      if (taskbarEl) {
        applySolidSurface(taskbarEl, palette.taskbar);
        if (hasInlineStyle(taskbarEl)) {
          taskbarEl.style.borderTop = `2px solid ${palette.taskbarBorderTop}`;
        }
      }

      const isClassicBevel = resolvedChromeId === 'classic-bevel' || resolvedChromeId === 'classic-slate';
      const startBtn = document.getElementById('start-menu-btn');
      if (startBtn) {
        if (isCobaltStyle) {
          startBtn.innerHTML = `<span class="start-flag" style="width:18px;height:18px;display:inline-flex;align-items:center;justify-content:center;pointer-events:none;">${SVG_ICONS.hrosStartCrest}</span><span class="start-text" style="font-family:'DejaVu Sans',sans-serif;font-style:italic;font-weight:bold;font-size:14px;color:#ffffff;text-shadow:1px 1px 1px #14490e;letter-spacing:0.3px;pointer-events:none;">start</span>`;
          if (hasInlineStyle(startBtn)) {
            startBtn.style.color = '#ffffff';
            startBtn.style.border = '';
            startBtn.style.borderRadius = '';
          }
        } else if (isClassicBevel) {
          startBtn.innerHTML = `<span class="start-flag" style="width:16px;height:16px;display:inline-flex;align-items:center;justify-content:center;pointer-events:none;">${SVG_ICONS.hrosStartCrest}</span><span class="start-text" style="font-family:'DejaVu Sans',sans-serif;font-style:normal;font-weight:bold;font-size:11.5px;color:#000000;text-shadow:none;pointer-events:none;">Start</span>`;
          if (hasInlineStyle(startBtn)) {
            startBtn.style.color = '#000000';
            startBtn.style.borderTop = '2px solid #ffffff';
            startBtn.style.borderLeft = '2px solid #ffffff';
            startBtn.style.borderRight = '2px solid #404040';
            startBtn.style.borderBottom = '2px solid #404040';
            startBtn.style.borderRadius = '0';
          }
        } else {
          startBtn.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="#ffffff"><path d="M4 4h7v7H4V4zm0 9h7v7H4v-7zm9-9h7v7h-7V4zm0 9h7v7h-7v-7z"/></svg><span>Apps</span>`;
          if (hasInlineStyle(startBtn)) {
            startBtn.style.color = '#ffffff';
            startBtn.style.border = '';
            startBtn.style.borderRadius = '0';
          }
        }
        applySolidSurface(startBtn, palette.startButton);
        const startHoverBg = lightenHex(palette.startButton, 20);
        startBtn.onmouseenter = () => applySolidSurface(startBtn, startHoverBg);
        startBtn.onmouseleave = () => applySolidSurface(startBtn, palette.startButton);
      }

      const trayEl = document.getElementById('taskbar-system-tray');
      if (trayEl) {
        applySolidSurface(trayEl, palette.tray);
      }
    }

    const isClassicTab = resolvedChromeId === 'classic-bevel' || resolvedChromeId === 'classic-slate';
    const tabTextColor = isClassicTab ? '#000000' : '#ffffff';
    const applyTabTheme = (tabEl: HTMLElement, isTabActive: boolean): void => {
      const restTabBg = isTabActive ? palette.activeTab : palette.inactiveTab;
      applySolidSurface(tabEl, restTabBg);
      bindTaskbarTabHover(tabEl);
      if (hasInlineStyle(tabEl)) {
        tabEl.style.color = tabTextColor;
        if (isClassicTab) {
          tabEl.style.borderTop = isTabActive ? '1px solid #404040' : '1px solid #ffffff';
          tabEl.style.borderLeft = isTabActive ? '1px solid #404040' : '1px solid #ffffff';
          tabEl.style.borderRight = isTabActive ? '1px solid #ffffff' : '1px solid #404040';
          tabEl.style.borderBottom = isTabActive ? '1px solid #ffffff' : '1px solid #404040';
          tabEl.style.borderRadius = '0';
        } else {
          tabEl.style.border = '';
          tabEl.style.borderRadius = '';
        }
      }
      if (typeof tabEl.querySelector === 'function') {
        const labelSpan = (tabEl.querySelector('.tb-tab-title') || tabEl.querySelector('span:last-child')) as HTMLElement | null;
        if (labelSpan && hasInlineStyle(labelSpan)) labelSpan.style.color = tabTextColor;
      }
    };
    const updatedFrames = new Set<HTMLElement>();
    const updatedTabs = new Set<HTMLElement>();
    const wmRef = typeof window !== 'undefined' ? window.__hros_wm : undefined;
    if (wmRef && typeof wmRef.getOpenWindows === 'function') {
      for (const w of wmRef.getOpenWindows()) {
        const frameEl = w.element;
        if (frameEl) {
          updatedFrames.add(frameEl);
          const isWinActive =
            !w.isMinimized &&
            Boolean(frameEl.classList && typeof frameEl.classList.contains === 'function' && frameEl.classList.contains('active'));
          applyWindowChromeSurfaces(frameEl, isWinActive, palette);
        }
        if (w.taskbarButton) {
          updatedTabs.add(w.taskbarButton);
          const isTabActive =
            !w.isMinimized &&
            Boolean(
              w.taskbarButton.classList &&
                typeof w.taskbarButton.classList.contains === 'function' &&
                w.taskbarButton.classList.contains('active')
            );
          applyTabTheme(w.taskbarButton, isTabActive);
        }
      }
    }

    if (typeof document.querySelectorAll === 'function') {
      document.querySelectorAll('.window-frame').forEach(node => {
        const frameEl = node as HTMLElement;
        if (updatedFrames.has(frameEl)) return;
        const isWinActive = Boolean(
          frameEl.classList && typeof frameEl.classList.contains === 'function' && frameEl.classList.contains('active')
        );
        applyWindowChromeSurfaces(frameEl, isWinActive, palette);
      });

      document.querySelectorAll('.taskbar-tab').forEach(node => {
        const tabEl = node as HTMLElement;
        if (updatedTabs.has(tabEl)) return;
        const isTabActive = Boolean(
          tabEl.classList &&
            typeof tabEl.classList.contains === 'function' &&
            tabEl.classList.contains('active') &&
            !tabEl.classList.contains('minimized')
        );
        applyTabTheme(tabEl, isTabActive);
      });
    }
  }
}

export const THEME_MANAGER = new ThemeManager();

export function getActiveThemeChromePalette(themeId?: ThemeChromeId | string): ThemeChromePalette {
  if (typeof themeId === 'string') {
    const normArg = normalizeThemeChromeId(themeId);
    if (normArg) {
      return THEME_CHROME_PALETTES[normArg];
    }
  }
  if (
    typeof document !== 'undefined' &&
    document.body &&
    typeof document.body.getAttribute === 'function'
  ) {
    const domAttr = document.body.getAttribute('data-theme');
    const normDom = domAttr ? normalizeThemeChromeId(domAttr) : null;
    if (normDom) {
      return THEME_CHROME_PALETTES[normDom];
    }
  }
  return THEME_CHROME_PALETTES[THEME_MANAGER.getActiveChromeId()];
}

export const SOLID_PNG_MAP: Record<string, string> = createSolidPngCssMapProxy();

if (typeof window !== 'undefined') {
  window.__hros_theme = THEME_MANAGER;
  window.setTheme = (name: ThemeName | ThemeChromeId | string) => {
    const norm = normalizeThemeChromeId(String(name || ''));
    if (norm) {
      THEME_MANAGER.setTheme(norm);
    }
  };
  window.getTheme = () => THEME_MANAGER.getTheme();
  window.__BG_PNG_MAP = SOLID_PNG_MAP;
  window.__bgPng = (hex: string) => {
    const uri = bgrSolidPngDataUri(hex || '');
    return uri ? `url("${uri}")` : '';
  };
}
