/**
 * CosmoBrowse — Per-Tab Page Zoom Ladder, Shortcuts & Static Surface Scaling
 * ==========================================================================
 * Single Source of Truth for CosmoBrowse zoom clamping, discrete ladder steps,
 * keyboard shortcut matching, static/in-DOM surface scaling, toolbar indicator
 * updates, and per-tab zoom lifecycle coordination.
 */

export const MIN_ZOOM_PCT = 25;
export const MAX_ZOOM_PCT = 300;
export const DEFAULT_ZOOM_PCT = 100;

export const ZOOM_LADDER_PCT: readonly number[] = [
  25, 33, 50, 67, 75, 80, 90, 100, 110, 125, 150, 175, 200, 250, 300,
];

const BASE_PAGE_REM_PX = 16;
const BASE_SURFACE_FONT_PX = 12;
const ZOOM_DATA_ATTR = 'data-zoom-pct';
const CSS_ZOOM_PROBE_VALUE = '1.25';

export type BrowserZoomDirection = 1 | -1;
export type BrowserZoomAction = 'in' | 'out' | 'reset';

export interface BrowserZoomSessionRef {
  readonly id: string;
  zoomPct?: number;
  isNativeView?: boolean;
}

export interface BrowserZoomControllerDeps {
  readonly viewSurface: HTMLElement | null;
  readonly zoomPill: HTMLElement | null;
  readonly statusText: HTMLElement | null;
  readonly getActiveSession: () => BrowserZoomSessionRef;
  readonly sendNativeZoom: (tabId: string, zoomPct: number) => void;
}

export interface BrowserZoomController {
  readonly getZoomPct: () => number;
  readonly setZoomPct: (nextPct: number, announceStatus?: boolean) => void;
  readonly stepZoom: (dir: BrowserZoomDirection) => void;
  readonly resetZoom: () => void;
  readonly syncActiveTabZoom: (reapplyNative?: boolean) => void;
  readonly handleZoomKeydown: (e: KeyboardEvent) => boolean;
  readonly dispose: () => void;
}

export function clampZoomPct(rawPct: number): number {
  if (!Number.isFinite(rawPct)) return DEFAULT_ZOOM_PCT;
  return Math.max(MIN_ZOOM_PCT, Math.min(MAX_ZOOM_PCT, Math.round(rawPct)));
}

export function stepZoomPct(curPct: number, dir: BrowserZoomDirection): number {
  const cur = clampZoomPct(curPct);
  if (dir > 0) {
    for (const step of ZOOM_LADDER_PCT) {
      if (step > cur) return step;
    }
    return MAX_ZOOM_PCT;
  }
  for (let i = ZOOM_LADDER_PCT.length - 1; i >= 0; i--) {
    if (ZOOM_LADDER_PCT[i] < cur) return ZOOM_LADDER_PCT[i];
  }
  return MIN_ZOOM_PCT;
}

export function formatZoomPct(zoomPct: number): string {
  return `${clampZoomPct(zoomPct)}%`;
}

export function matchZoomShortcut(e: KeyboardEvent): BrowserZoomAction | null {
  if (!(e.ctrlKey || e.metaKey) || e.altKey) return null;
  const key = e.key || '';
  const code = e.code || '';
  if (key === '+' || key === '=' || code === 'NumpadAdd') {
    return 'in';
  }
  if (key === '-' || key === '_' || code === 'NumpadSubtract') {
    return 'out';
  }
  if (key === '0' || (!e.shiftKey && (code === 'Digit0' || code === 'Numpad0'))) {
    return 'reset';
  }
  return null;
}

function browserSupportsCssZoom(): boolean {
  return (
    typeof CSS !== 'undefined' &&
    typeof CSS.supports === 'function' &&
    CSS.supports('zoom', CSS_ZOOM_PROBE_VALUE)
  );
}

function resetStaticSurfaceStyles(viewSurface: HTMLElement): void {
  if (!viewSurface.style) return;
  viewSurface.style.zoom = '';
  viewSurface.style.fontSize = '';
  if (typeof viewSurface.style.setProperty === 'function') {
    viewSurface.style.setProperty('--hros-page-rem', `${BASE_PAGE_REM_PX}px`);
  }
}

export function applyStaticSurfaceZoom(viewSurface: HTMLElement | null, zoomPct: number): void {
  if (!viewSurface) return;
  const pct = clampZoomPct(zoomPct);
  if (typeof viewSurface.setAttribute === 'function') {
    viewSurface.setAttribute(ZOOM_DATA_ATTR, String(pct));
  }
  if (!viewSurface.style) return;
  if (pct === DEFAULT_ZOOM_PCT) {
    resetStaticSurfaceStyles(viewSurface);
    return;
  }
  viewSurface.style.zoom = `${pct}%`;
  if (browserSupportsCssZoom()) {
    viewSurface.style.fontSize = '';
    if (typeof viewSurface.style.setProperty === 'function') {
      viewSurface.style.setProperty('--hros-page-rem', `${BASE_PAGE_REM_PX}px`);
    }
    return;
  }
  const scaledRemPx = Math.round(((BASE_PAGE_REM_PX * pct) / DEFAULT_ZOOM_PCT) * 100) / 100;
  const scaledFontPx = Math.round(((BASE_SURFACE_FONT_PX * pct) / DEFAULT_ZOOM_PCT) * 100) / 100;
  if (typeof viewSurface.style.setProperty === 'function') {
    viewSurface.style.setProperty('--hros-page-rem', `${scaledRemPx}px`);
  }
  viewSurface.style.fontSize = `${scaledFontPx}px`;
}

export function updateZoomIndicatorBadge(badge: HTMLElement | null, zoomPct: number): void {
  if (!badge) return;
  const pct = clampZoomPct(zoomPct);
  badge.textContent = formatZoomPct(pct);
  if (typeof badge.setAttribute === 'function') {
    badge.setAttribute(ZOOM_DATA_ATTR, String(pct));
  }
  if (badge.style) {
    badge.style.display = pct === DEFAULT_ZOOM_PCT ? 'none' : 'inline-flex';
  }
}

export function createBrowserZoomController(deps: BrowserZoomControllerDeps): BrowserZoomController {
  const getZoomPct = (): number => clampZoomPct(deps.getActiveSession().zoomPct ?? DEFAULT_ZOOM_PCT);

  const applyForSession = (
    sess: BrowserZoomSessionRef,
    pct: number,
    reapplyNative: boolean,
    announceStatus: boolean
  ): void => {
    const clamped = clampZoomPct(pct);
    sess.zoomPct = clamped;
    if (sess.isNativeView) {
      if (deps.viewSurface) {
        resetStaticSurfaceStyles(deps.viewSurface);
        if (typeof deps.viewSurface.setAttribute === 'function') {
          deps.viewSurface.setAttribute(ZOOM_DATA_ATTR, String(clamped));
        }
      }
      if (reapplyNative) {
        deps.sendNativeZoom(sess.id, clamped);
      }
    } else {
      applyStaticSurfaceZoom(deps.viewSurface, clamped);
    }
    updateZoomIndicatorBadge(deps.zoomPill, clamped);
    if (announceStatus && deps.statusText) {
      deps.statusText.textContent = `Zoom ${formatZoomPct(clamped)}`;
    }
  };

  const setZoomPct = (nextPct: number, announceStatus: boolean = false): void => {
    applyForSession(deps.getActiveSession(), nextPct, true, announceStatus);
  };

  const stepZoom = (dir: BrowserZoomDirection): void => {
    setZoomPct(stepZoomPct(getZoomPct(), dir), true);
  };

  const resetZoom = (): void => {
    setZoomPct(DEFAULT_ZOOM_PCT, true);
  };

  const syncActiveTabZoom = (reapplyNative: boolean = false): void => {
    const sess = deps.getActiveSession();
    applyForSession(sess, sess.zoomPct ?? DEFAULT_ZOOM_PCT, reapplyNative, false);
  };

  const handleZoomKeydown = (e: KeyboardEvent): boolean => {
    const action = matchZoomShortcut(e);
    if (!action) return false;
    e.preventDefault();
    if (action === 'in') stepZoom(1);
    else if (action === 'out') stepZoom(-1);
    else resetZoom();
    return true;
  };

  if (deps.zoomPill) {
    deps.zoomPill.onclick = (e: MouseEvent) => {
      e.stopPropagation();
      resetZoom();
    };
  }
  updateZoomIndicatorBadge(deps.zoomPill, DEFAULT_ZOOM_PCT);

  return {
    getZoomPct,
    setZoomPct,
    stepZoom,
    resetZoom,
    syncActiveTabZoom,
    handleZoomKeydown,
    dispose: () => {
      if (deps.zoomPill) {
        deps.zoomPill.onclick = null;
      }
      applyStaticSurfaceZoom(deps.viewSurface, DEFAULT_ZOOM_PCT);
      updateZoomIndicatorBadge(deps.zoomPill, DEFAULT_ZOOM_PCT);
    },
  };
}
