/**
 * CosmoBrowse Built-In Start Page (`about:home`) & Media Hub (`about:media`)
 * ==========================================================================
 * Offline-first Cobalt Classic landing page with search/URL omnibox, quick-access
 * tiles, persisted favorites, and live OS REST telemetry, plus an interactive
 * HTML5 Canvas waveform + PCM tone synthesizer + SVG showcase Media Hub.
 */

import { AppId, BROWSER_URLS, ShellEvent, escapeHtml } from '../core/types';
import { applySolidSurface, isStaticWebHost } from '../core/surface';
import { AUDIO_ENGINE } from '../core/audio';
import { HR_HOST_SDK } from '../core/hr_host_sdk';
import { VS6_SVG_ICONS } from '../core/hr_debugger_theme';
import { BrowserBookmarkEntry, loadPersistedBookmarks } from './browser_chrome';

interface StartTile {
  label: string;
  sub: string;
  url: string;
  accent: string;
  iconSvg: string;
}

const mkTileSvg = (inner: string): string =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:block;pointer-events:none;">${inner}</svg>`;

const START_QUICK_TILES: readonly StartTile[] = [
  {
    label: 'Example.org',
    sub: 'HTTPS TLS 1.3',
    url: BROWSER_URLS.EXAMPLE_ORG,
    accent: '#0284c7',
    iconSvg: mkTileSvg('<circle cx="8" cy="8" r="5.5" fill="none" stroke="#ffffff" stroke-width="1.4"/><ellipse cx="8" cy="8" rx="2.7" ry="5.5" fill="none" stroke="#ffffff" stroke-width="1.2"/><line x1="2.6" y1="8" x2="13.4" y2="8" stroke="#ffffff" stroke-width="1.2"/>'),
  },
  {
    label: 'WASM Suite',
    sub: 'WebAssembly',
    url: `${BROWSER_URLS.GATEWAY_BASE}wasm_test_runner.html`,
    accent: '#334155',
    iconSvg: mkTileSvg('<polygon points="8,1.8 13.8,5 13.8,11 8,14.2 2.2,11 2.2,5" fill="none" stroke="#ffffff" stroke-width="1.4"/><polyline points="4.5,6.8 6,10.5 8,7.4 10,10.5 11.5,6.8" fill="none" stroke="#ffffff" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>'),
  },
  {
    label: 'Servo Engine',
    sub: 'servo.org',
    url: 'https://servo.org',
    accent: '#0f766e',
    iconSvg: mkTileSvg('<polygon points="8,2 14,8 8,14 2,8" fill="none" stroke="#ffffff" stroke-width="1.4"/><circle cx="8" cy="8" r="2.2" fill="#ffffff"/>'),
  },
  {
    label: 'Media Hub',
    sub: 'Audio & SVG',
    url: BROWSER_URLS.MEDIA_HUB,
    accent: '#7c3aed',
    iconSvg: mkTileSvg('<path d="M6.5 11.2V4.2L12.5 3V9.8" fill="none" stroke="#ffffff" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/><circle cx="4.8" cy="11.5" r="1.9" fill="#ffffff"/><circle cx="10.8" cy="10.1" r="1.9" fill="#ffffff"/>'),
  },
  {
    label: 'Tools Hub',
    sub: 'Dev & Tests',
    url: BROWSER_URLS.TOOLS_PORTAL,
    accent: '#2563eb',
    iconSvg: mkTileSvg('<path d="M10.2 3.2A3.2 3.2 0 0 0 6.8 7.6L3 11.4L4.6 13L8.4 9.2A3.2 3.2 0 0 0 12.8 5.8L10.8 7.2L8.8 5.2Z" fill="none" stroke="#ffffff" stroke-width="1.3" stroke-linejoin="round"/>'),
  },
  {
    label: 'Telemetry',
    sub: 'Cluster Stats',
    url: BROWSER_URLS.TEST_DASHBOARD,
    accent: '#15803d',
    iconSvg: mkTileSvg('<polyline points="2,10.2 5.2,10.2 6.8,4.2 9.4,11.8 11,7.6 14,7.6" fill="none" stroke="#ffffff" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>'),
  },
  {
    label: 'W3C Acid2',
    sub: 'CSS Standards',
    url: BROWSER_URLS.ACID2,
    accent: '#d97706',
    iconSvg: mkTileSvg('<circle cx="8" cy="8" r="5.6" fill="none" stroke="#ffffff" stroke-width="1.4"/><circle cx="6" cy="6.6" r="0.9" fill="#ffffff"/><circle cx="10" cy="6.6" r="0.9" fill="#ffffff"/><path d="M5.4 9.6Q8 12 10.6 9.6" fill="none" stroke="#ffffff" stroke-width="1.3" stroke-linecap="round"/>'),
  },
  {
    label: 'Async APIs',
    sub: 'Fetch & XHR',
    url: BROWSER_URLS.ASYNC_FETCH,
    accent: '#b91c1c',
    iconSvg: mkTileSvg('<polyline points="4.5,5.2 2.2,7.5 4.5,9.8" fill="none" stroke="#ffffff" stroke-width="1.4" stroke-linecap="round"/><line x1="2.6" y1="7.5" x2="10.2" y2="7.5" stroke="#ffffff" stroke-width="1.3"/><polyline points="11.5,6.2 13.8,8.5 11.5,10.8" fill="none" stroke="#ffffff" stroke-width="1.4" stroke-linecap="round"/><line x1="5.8" y1="8.5" x2="13.4" y2="8.5" stroke="#ffffff" stroke-width="1.3"/>'),
  },
];

export function renderCosmoStartPageHtml(bookmarks: BrowserBookmarkEntry[]): string {
  const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
  const sysStats = HR_HOST_SDK.sys.getStats();
  const tilesHtml = START_QUICK_TILES.map(
    t => `<button type="button" class="sp-tile" data-url="${escapeHtml(t.url)}" style="display:flex;align-items:center;gap:8px;padding:7px 9px;background-color:#ffffff;border:1px solid #b8cbe6;cursor:pointer;text-align:left;box-sizing:border-box;width:calc(25% - 6px);min-width:128px;flex:1 1 132px;font-family:'DejaVu Sans',sans-serif;">
      <span class="sp-tile-badge" data-bg="${t.accent}" style="width:24px;height:24px;flex-shrink:0;display:flex;align-items:center;justify-content:center;background-color:${t.accent};color:#ffffff;">${t.iconSvg}</span>
      <span style="min-width:0;overflow:hidden;">
        <span style="display:block;font-size:11px;font-weight:bold;color:#0f2b5b;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(t.label)}</span>
        <span style="display:block;font-size:9.5px;color:#64748b;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(t.sub)}</span>
      </span>
    </button>`
  ).join('');

  const staticWeb = isStaticWebHost();
  const favChips = bookmarks
    .slice(0, 8)
    .map(b => {
      const extNewTab = staticWeb && /^https:\/\/dmnk\.co\/hr-lang\b/i.test(b.url);
      const hrefAttr = extNewTab ? `${escapeHtml(b.url)}" target="_blank" rel="noopener` : '#';
      return `<a href="${hrefAttr}" class="sp-fav-chip"${extNewTab ? ' data-ext-tab="1"' : ''} data-url="${escapeHtml(b.url)}" style="display:inline-flex;align-items:center;gap:4px;padding:3px 8px;background-color:#eef4fc;border:1px solid #b8cbe6;color:#0f2b5b;text-decoration:none;font-size:10.5px;max-width:180px;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;">${VS6_SVG_ICONS.starFav}<span>${escapeHtml(b.title)}</span></a>`;
    })
    .join('');

  return `<div class="cosmo-startpage" style="min-height:100%;background-color:#f4f7fc;color:#0f172a;font-family:'DejaVu Sans',sans-serif;padding:22px 24px 20px 24px;box-sizing:border-box;">
    <div style="max-width:610px;margin:0 auto;display:flex;flex-direction:column;gap:14px;">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;border-bottom:1px solid #cbd5e1;padding-bottom:10px;">
        <div style="display:flex;align-items:center;gap:10px;">
          <div style="width:30px;height:30px;display:flex;align-items:center;justify-content:center;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28" width="28" height="28" style="display:block;pointer-events:none;"><circle cx="14" cy="14" r="11.5" fill="#2563eb" stroke="#1e3a8a" stroke-width="1.2"/><ellipse cx="14" cy="14" rx="5.5" ry="11.5" fill="none" stroke="#bfdbfe" stroke-width="1.1"/><line x1="3" y1="14" x2="25" y2="14" stroke="#bfdbfe" stroke-width="1.1"/><ellipse cx="14" cy="14" rx="13" ry="4.5" transform="rotate(-24 14 14)" fill="none" stroke="#facc15" stroke-width="1.8"/></svg></div>
          <div>
            <div style="font-size:16px;font-weight:bold;color:#003399;line-height:1.2;">CosmoBrowse</div>
            <div style="font-size:10.5px;color:#475569;">Servo 0.9.0 WebEngine &bull; SpiderMonkey JIT &bull; TLS 1.3</div>
          </div>
        </div>
        <div id="sp-live-node-bar" style="font-size:10px;color:#1e3a8a;background-color:#e0ebfa;border:1px solid #b8cbe6;padding:3px 8px;font-family:'DejaVu Sans Mono',monospace;font-variant-numeric:tabular-nums;white-space:nowrap;">${escapeHtml(sysInfo.arch)} &bull; ${sysStats.memoryTotalMb} MB &bull; ${sysInfo.cpuCores}c</div>
      </div>

      <div style="display:flex;gap:6px;align-items:center;">
        <input id="sp-search-input" type="text" placeholder="Enter URL (https://...) or search local docs..." style="flex:1;height:28px;border:1px solid #5b7ea8;background-color:#ffffff;color:#0f172a;padding:0 10px;font-size:11.5px;font-family:'DejaVu Sans',sans-serif;outline:none;box-sizing:border-box;" />
        <button id="sp-search-btn" type="button" style="height:28px;padding:0 14px;background-color:#245edb;color:#ffffff;border:1px solid #003c74;font-size:11px;font-weight:bold;cursor:pointer;font-family:'DejaVu Sans',sans-serif;">Go</button>
      </div>

      <div>
        <div style="font-size:10.5px;font-weight:bold;color:#334155;margin-bottom:6px;">Quick Access</div>
        <div style="display:flex;flex-wrap:wrap;gap:8px;">${tilesHtml}</div>
      </div>

      ${favChips ? `<div><div style="font-size:10.5px;font-weight:bold;color:#334155;margin-bottom:6px;">Favorites (C:\\bookmarks.json)</div><div style="display:flex;flex-wrap:wrap;gap:6px;">${favChips}</div></div>` : ''}
    </div>
  </div>`;
}

export function renderCosmoMediaHubHtml(): string {
  const exfatFiles = HR_HOST_SDK.fs
    .listDirectory('/mnt/exfat')
    .filter(f => f.type === 'file' && /\.(?:png|bmp|svg|jpe?g|webp)$/i.test(f.name));
  const filesHtml =
    exfatFiles.length > 0
      ? exfatFiles
          .map(
            f => `<button type="button" class="media-open-paint" data-path="/mnt/exfat/${escapeHtml(f.name)}" style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;background-color:#ffffff;border:1px solid #7f9db9;color:#0f2b5b;font-size:10.5px;cursor:pointer;">${escapeHtml(f.name)} <span style="color:#64748b;">(${f.size} B)</span></button>`
          )
          .join('')
      : '<span style="font-size:10.5px;color:#64748b;">No image files found on C:\\</span>';

  const notes: ReadonlyArray<[string, number]> = [
    ['C4', 262], ['D4', 294], ['E4', 330], ['F4', 349], ['G4', 392], ['A4', 440], ['C5', 523],
  ];
  const noteBtns = notes
    .map(
      ([lbl, hz]) => `<button type="button" class="media-tone-btn" data-hz="${hz}" style="padding:5px 10px;background-color:#ffffff;border:1px solid #5b7ea8;color:#0f2b5b;font-size:11px;font-weight:bold;cursor:pointer;font-variant-numeric:tabular-nums;">${lbl}<span style="display:block;font-size:9px;font-weight:normal;color:#64748b;">${hz} Hz</span></button>`
    )
    .join('');

  return `<div class="cosmo-media-hub" style="min-height:100%;background-color:#f4f7fc;color:#0f172a;font-family:'DejaVu Sans',sans-serif;padding:16px 20px;box-sizing:border-box;">
    <div style="max-width:600px;margin:0 auto;display:flex;flex-direction:column;gap:12px;">
      <div style="display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #cbd5e1;padding-bottom:8px;">
        <div>
          <div style="font-size:15px;font-weight:bold;color:#003399;">CosmoBrowse Media &amp; Graphics Hub</div>
          <div style="font-size:10.5px;color:#475569;">PCM Audio Synthesizer &bull; HTML5 2D Canvas &bull; Servo resvg Vector Gallery</div>
        </div>
        <span id="media-status" style="font-size:10px;color:#0f766e;background-color:#e0f2fe;border:1px solid #7f9db9;padding:3px 8px;font-variant-numeric:tabular-nums;">Ready &bull; 440 Hz</span>
      </div>

      <div style="background-color:#0f172a;border:1px solid #334155;padding:8px;box-sizing:border-box;">
        <canvas id="media-wave-canvas" width="560" height="84" style="display:block;width:100%;height:84px;background-color:#0f172a;"></canvas>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
        ${noteBtns}
        <button type="button" id="media-sfx-ding" style="padding:6px 10px;background-color:#ece9d8;border:1px solid #7f9db9;color:#0f172a;font-size:10.5px;cursor:pointer;">Ding</button>
        <button type="button" id="media-sfx-chime" style="padding:6px 10px;background-color:#ece9d8;border:1px solid #7f9db9;color:#0f172a;font-size:10.5px;cursor:pointer;">Chime</button>
      </div>

      <div style="display:flex;gap:10px;align-items:center;background-color:#ffffff;border:1px solid #b8cbe6;padding:8px 12px;">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 40" width="64" height="40"><rect width="64" height="40" rx="4" fill="#dbeafe"/><circle cx="48" cy="12" r="6" fill="#facc15"/><polygon points="6,36 24,14 42,36" fill="#2563eb"/><polygon points="28,36 44,18 60,36" fill="#1e3a8a"/></svg>
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 40" width="64" height="40"><rect width="64" height="40" rx="4" fill="#ecfdf5"/><path d="M8 28 Q 20 6, 32 20 T 56 12" fill="none" stroke="#16a34a" stroke-width="3" stroke-linecap="round"/><circle cx="32" cy="20" r="3.5" fill="#0f766e"/></svg>
        <div style="font-size:10.5px;color:#334155;line-height:1.4;"><b>Native sRGB SVG (resvg 0.50)</b><br>Click any tone above to synthesize PCM audio and plot its waveform.</div>
      </div>

      <div>
        <div style="font-size:10.5px;font-weight:bold;color:#334155;margin-bottom:5px;">ExFAT Images (Open in PixelPaint)</div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;">${filesHtml}</div>
      </div>
    </div>
  </div>`;
}

export function bindCosmoBuiltinPage(
  viewSurface: HTMLElement,
  targetUrl: string,
  navigateTo: (url: string) => void
): void {
  if (targetUrl === BROWSER_URLS.DEFAULT_HOME) {
    const root = viewSurface.querySelector('.cosmo-startpage') as HTMLElement | null;
    if (root) applySolidSurface(root, '#f4f7fc');
    const goBtn = viewSurface.querySelector('#sp-search-btn') as HTMLElement | null;
    if (goBtn) {
      applySolidSurface(goBtn, '#245edb');
      goBtn.onmouseenter = () => { applySolidSurface(goBtn, '#1d4ed8'); goBtn.style.borderColor = '#1e3a8a'; };
      goBtn.onmouseleave = () => { applySolidSurface(goBtn, '#245edb'); goBtn.style.borderColor = '#003c74'; };
    }
    const nodeBar = viewSurface.querySelector('#sp-live-node-bar') as HTMLElement | null;
    if (nodeBar) applySolidSurface(nodeBar, '#e0ebfa');
    viewSurface.querySelectorAll('.sp-tile').forEach(el => {
      const btn = el as HTMLElement;
      applySolidSurface(btn, '#ffffff');
      const badge = btn.querySelector('.sp-tile-badge') as HTMLElement | null;
      const bg = badge?.getAttribute('data-bg');
      if (badge && bg) applySolidSurface(badge, bg);
      btn.onmouseenter = () => {
        applySolidSurface(btn, '#eef4fc');
        btn.style.borderColor = '#316ac5';
      };
      btn.onmouseleave = () => {
        applySolidSurface(btn, '#ffffff');
        btn.style.borderColor = '#b8cbe6';
      };
      btn.onclick = () => {
        const u = btn.getAttribute('data-url');
        if (u) navigateTo(u);
      };
    });
    viewSurface.querySelectorAll('.sp-fav-chip').forEach(el => {
      const a = el as HTMLElement;
      applySolidSurface(a, '#eef4fc');
      a.onmouseenter = () => {
        applySolidSurface(a, '#dbeafe');
        a.style.borderColor = '#316ac5';
        a.style.color = '#003399';
      };
      a.onmouseleave = () => {
        applySolidSurface(a, '#eef4fc');
        a.style.borderColor = '#b8cbe6';
        a.style.color = '#0f2b5b';
      };
      a.onclick = ev => {
        if (a.getAttribute('data-ext-tab') === '1') return;
        ev.preventDefault();
        const u = a.getAttribute('data-url');
        if (u) navigateTo(u);
      };
    });
    const input = viewSurface.querySelector('#sp-search-input') as HTMLInputElement | null;
    const submitSearch = () => {
      const q = (input?.value || '').trim();
      if (!q) return;
      if (/^(?:https?|about|file):/i.test(q) || (q.includes('.') && !q.includes(' '))) {
        navigateTo(q);
      } else {
        navigateTo(`${BROWSER_URLS.GATEWAY_BASE}test_search_results.html?q=${encodeURIComponent(q)}`);
      }
    };
    if (goBtn) goBtn.onclick = submitSearch;
    if (input) {
      input.onkeydown = ev => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          submitSearch();
        }
      };
    }
    if (nodeBar) {
      const updateNodeBar = (): void => {
        const info = HR_HOST_SDK.sys.getSystemInfo();
        const st = HR_HOST_SDK.sys.getStats();
        nodeBar.textContent = `${info.arch} • ${st.memoryTotalMb} MB • ${info.cpuCores}c`;
      };
      updateNodeBar();
      const unsub = HR_HOST_SDK.sys.onTelemetryUpdate(() => {
        if (typeof document !== 'undefined' && document.body && !document.body.contains(nodeBar)) {
          unsub();
          return;
        }
        updateNodeBar();
      });
      if (typeof HR_HOST_SDK.api?.get === 'function') {
        void HR_HOST_SDK.api.get('/api/kernel/status').then(updateNodeBar).catch(err => {
          console.debug('[CosmoStartPage] Live telemetry bar refresh skipped:', err);
        });
      }
    }
    return;
  }

  if (targetUrl === BROWSER_URLS.MEDIA_HUB) {
    const root = viewSurface.querySelector('.cosmo-media-hub') as HTMLElement | null;
    if (root) applySolidSurface(root, '#f4f7fc');
    const cvs = viewSurface.querySelector('#media-wave-canvas') as HTMLCanvasElement | null;
    const statusEl = viewSurface.querySelector('#media-status') as HTMLElement | null;
    const drawWave = (freqHz: number) => {
      if (!cvs) return;
      const ctx = cvs.getContext('2d');
      if (!ctx) return;
      ctx.fillStyle = '#0f172a';
      ctx.fillRect(0, 0, cvs.width, cvs.height);
      ctx.strokeStyle = '#1e293b';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, cvs.height / 2);
      ctx.lineTo(cvs.width, cvs.height / 2);
      ctx.stroke();
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 2;
      ctx.beginPath();
      const cycles = Math.max(2, Math.min(12, freqHz / 65));
      for (let x = 0; x < cvs.width; x++) {
        const y = cvs.height / 2 + Math.sin((x / cvs.width) * Math.PI * 2 * cycles) * (cvs.height * 0.36);
        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
    };
    drawWave(440);
    viewSurface.querySelectorAll('.media-tone-btn').forEach(el => {
      const btn = el as HTMLElement;
      applySolidSurface(btn, '#ffffff');
      btn.onmouseenter = () => { applySolidSurface(btn, '#dbeafe'); btn.style.borderColor = '#316ac5'; };
      btn.onmouseleave = () => { applySolidSurface(btn, '#ffffff'); btn.style.borderColor = '#5b7ea8'; };
      btn.onclick = () => {
        const hz = parseInt(btn.getAttribute('data-hz') || '440', 10) || 440;
        AUDIO_ENGINE.playTone(hz, 220, 140);
        drawWave(hz);
        if (statusEl) statusEl.textContent = `Playing • ${hz} Hz`;
      };
    });
    const ding = viewSurface.querySelector('#media-sfx-ding') as HTMLElement | null;
    if (ding) {
      ding.onmouseenter = () => { applySolidSurface(ding, '#dbeafe'); ding.style.borderColor = '#316ac5'; };
      ding.onmouseleave = () => { applySolidSurface(ding, '#ece9d8'); ding.style.borderColor = '#7f9db9'; };
      ding.onclick = () => {
        AUDIO_ENGINE.playDing();
        drawWave(622);
        if (statusEl) statusEl.textContent = 'System Ding';
      };
    }
    const chime = viewSurface.querySelector('#media-sfx-chime') as HTMLElement | null;
    if (chime) {
      chime.onmouseenter = () => { applySolidSurface(chime, '#dbeafe'); chime.style.borderColor = '#316ac5'; };
      chime.onmouseleave = () => { applySolidSurface(chime, '#ece9d8'); chime.style.borderColor = '#7f9db9'; };
      chime.onclick = () => {
        AUDIO_ENGINE.playStartup();
        drawWave(523);
        if (statusEl) statusEl.textContent = 'System Chime';
      };
    }
    viewSurface.querySelectorAll('.media-open-paint').forEach(el => {
      const btn = el as HTMLElement;
      btn.onmouseenter = () => { applySolidSurface(btn, '#eef4fc'); btn.style.borderColor = '#316ac5'; };
      btn.onmouseleave = () => { applySolidSurface(btn, '#ffffff'); btn.style.borderColor = '#7f9db9'; };
      btn.onclick = () => {
        const p = btn.getAttribute('data-path');
        if (p && typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Paint, args: [p] } }));
        }
      };
    });
  }
}

export function renderFavoritesBarHtml(
  bookmarks: BrowserBookmarkEntry[],
  currentUrl: string
): string {
  const chips = bookmarks
    .map(
      b => `<span style="display:inline-flex;align-items:center;border:1px solid #919b9c;background-color:${b.url === currentUrl ? '#dbeafe' : '#ffffff'};height:18px;box-sizing:border-box;">
        <button type="button" class="fav-bar-open" data-url="${escapeHtml(b.url)}" style="display:inline-flex;align-items:center;gap:3px;border:none;background:transparent;color:#0f2b5b;font-size:10px;padding:0 5px;cursor:pointer;max-width:130px;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;">${VS6_SVG_ICONS.starFav}<span>${escapeHtml(b.title)}</span></button>
        <button type="button" class="fav-bar-del" data-url="${escapeHtml(b.url)}" title="Remove favorite" style="display:inline-flex;align-items:center;justify-content:center;border:none;border-left:1px solid #cbd5e1;background:transparent;color:#64748b;padding:0 3px;cursor:pointer;">${VS6_SVG_ICONS.closeX}</button>
      </span>`
    )
    .join('');
  return `<span style="font-size:10px;font-weight:bold;color:#0f2b5b;flex-shrink:0;">Favorites:</span>
    <button type="button" id="fav-bar-pin" title="Pin current page to favorites" style="display:inline-flex;align-items:center;gap:3px;background-color:#ece9d8;border:1px solid #7f9db9;color:#0f2b5b;font-size:10px;padding:0 6px;height:18px;cursor:pointer;flex-shrink:0;">${VS6_SVG_ICONS.starFav}<span>Pin</span></button>
    <div style="display:flex;align-items:center;gap:4px;overflow-x:auto;flex:1;min-width:0;">${chips || '<span style="font-size:10px;color:#64748b;">No saved favorites yet</span>'}</div>
    <button type="button" id="fav-bar-close" title="Close favorites bar" style="display:inline-flex;align-items:center;justify-content:center;background-color:#ece9d8;border:1px solid #7f9db9;color:#334155;padding:0 4px;height:18px;cursor:pointer;flex-shrink:0;">${VS6_SVG_ICONS.closeX}</button>`;
}

export function getStartPageDefaultBookmarks(): BrowserBookmarkEntry[] {
  return loadPersistedBookmarks();
}
