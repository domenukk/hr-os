/**
 * PixelPaint Graphics Editor (paint.elf)
 * ======================================
 * Authentic classic Paint application with 16-tool sidebar palette,
 * non-destructive selection marquee overlay, 1x/2x Magnifier zoom,
 * 28-color swatch bar, and real-time HTML5 2D drawing canvas.
 */

import { AppDefinition, AppId, PAINT_OPEN_FILE_HOOKS, StartMenuSlot, WINDOW_CLOSE_HOOKS, WindowManagerInterface } from '../core/types';
import { applySolidSurface } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { hydrateServoToolIcons, refreshServoToolIconBg } from '../ui/vs6_icons';
import { AUDIO_ENGINE } from '../core/audio';
import { EXFAT_SERVICE } from '../core/exfat_service';

const ALLOWED_RASTER_DATA_URL_RE = /^data:image\/(?:png|bmp|gif|jpe?g|webp)(?:;[a-z0-9=+-]+)*,/i;
const ALLOWED_SVG_DATA_URL_RE = /^data:image\/svg\+xml(?:;[a-z0-9=+-]+)*,/i;

export function isValidPaintImageDataUrl(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed.startsWith('data:image/')) return false;
  if (ALLOWED_RASTER_DATA_URL_RE.test(trimmed)) return true;
  if (ALLOWED_SVG_DATA_URL_RE.test(trimmed)) {
    const lower = trimmed.toLowerCase();
    return !lower.includes('<script') && !lower.includes('javascript:') && !/\bon[a-z]+\s*=/.test(lower);
  }
  return false;
}

export const PaintApp: AppDefinition = {
  id: AppId.Paint,
  name: 'PixelPaint',
  subtitle: 'Graphics Editor',
  binaryPath: '/bin/paint.elf',
  iconSvg: SVG_ICONS.xpPaint,
  windowIconSvg: SVG_ICONS.paint,
  iconBg: 'transparent',
  category: 'Accessories',
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: 'PixelPaint',
  desktopShortcut: false,
  desktopShortcutLabel: 'PixelPaint',
  cliAliases: ['pixelpaint', 'paint.elf', 'pbrush', 'paint'],
  fileExtensions: ['png', 'bmp', 'jpg', 'jpeg'],
  hotkeys: ['F11', 'f11', '-', 'Minus'],
  ctrlAltShortcut: 'p',
  launch: (wm: WindowManagerInterface, args?: string[]) => {
    const existing = wm.getWindow(AppId.Paint);
    if (existing && existing.contentRendered) {
      if (args && args.length > 0 && args[0] && args[0].startsWith('/')) {
        const openHook = PAINT_OPEN_FILE_HOOKS.get(existing.element);
        if (openHook) openHook(args[0]);
      }
      wm.focusWindow(AppId.Paint);
      return;
    }

    AUDIO_ENGINE.playClick();

    wm.openWindow({
      id: AppId.Paint,
      title: 'untitled - PixelPaint',
      iconSvg: SVG_ICONS.paint,
      width: 520,
      height: 436,
      x: Math.max(20, Math.floor((window.innerWidth - 520) / 2)),
      y: Math.max(20, Math.floor((window.innerHeight - 436) / 2)),
      contentRenderer: (body, winState) => {
        body.style.background = '#ece9d8';
        body.style.backgroundColor = '#ece9d8';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';

        type PaintTool =
          | 'freeSelect'
          | 'select'
          | 'eraser'
          | 'fill'
          | 'picker'
          | 'magnifier'
          | 'pencil'
          | 'brush'
          | 'airbrush'
          | 'text'
          | 'line'
          | 'curve'
          | 'rect'
          | 'polygon'
          | 'ellipse'
          | 'roundRect';

        let currentTool: PaintTool = 'pencil';
        let strokeColor = '#000000';
        let fillColor = '#ffffff';
        let strokeSize = 2;
        let fillShapes = false;
        let zoomFactor: 1 | 2 = 1;
        let isDrawing = false;
        let startX = 0;
        let startY = 0;
        const undoStack: ImageData[] = [];
        const redoStack: ImageData[] = [];

        const floodFillCanvas = (targetCtx: CanvasRenderingContext2D, cvs: HTMLCanvasElement, sx: number, sy: number, hexColor: string) => {
          try {
            const w = cvs.width;
            const h = cvs.height;
            if (sx < 0 || sx >= w || sy < 0 || sy >= h) return;
            const imgData = targetCtx.getImageData(0, 0, w, h);
            if (!imgData || !imgData.data) {
              targetCtx.fillStyle = hexColor;
              targetCtx.fillRect(0, 0, w, h);
              return;
            }
            const data = imgData.data;
            const tr = parseInt(hexColor.slice(1, 3), 16) || 0;
            const tg = parseInt(hexColor.slice(3, 5), 16) || 0;
            const tb = parseInt(hexColor.slice(5, 7), 16) || 0;
            const startIdx = (sy * w + sx) * 4;
            const sr = data[startIdx];
            const sg = data[startIdx + 1];
            const sb = data[startIdx + 2];
            if (sr === tr && sg === tg && sb === tb) return;
            const visited = new Uint8Array(w * h);
            const queue = new Int32Array(w * h);
            let head = 0;
            let tail = 0;
            queue[tail++] = sy * w + sx;
            visited[sy * w + sx] = 1;
            while (head < tail) {
              const pos = queue[head++];
              const pIdx = pos * 4;
              data[pIdx] = tr;
              data[pIdx + 1] = tg;
              data[pIdx + 2] = tb;
              data[pIdx + 3] = 255;
              const px = pos % w;
              const py = (pos - px) / w;
              const neighbors = [
                px > 0 ? pos - 1 : -1,
                px + 1 < w ? pos + 1 : -1,
                py > 0 ? pos - w : -1,
                py + 1 < h ? pos + w : -1,
              ];
              for (const nPos of neighbors) {
                if (nPos >= 0 && !visited[nPos]) {
                  const nIdx = nPos * 4;
                  if (Math.abs(data[nIdx] - sr) <= 12 && Math.abs(data[nIdx + 1] - sg) <= 12 && Math.abs(data[nIdx + 2] - sb) <= 12) {
                    visited[nPos] = 1;
                    queue[tail++] = nPos;
                  }
                }
              }
            }
            targetCtx.putImageData(imgData, 0, 0);
          } catch (err) {
            console.debug('[PixelPaint] Flood fill fallback:', err);
            targetCtx.fillStyle = hexColor;
            targetCtx.fillRect(0, 0, cvs.width, cvs.height);
          }
        };

        const sprayAirbrush = (targetCtx: CanvasRenderingContext2D, x: number, y: number, color: string) => {
          targetCtx.fillStyle = color;
          const radius = 8;
          const density = 12;
          for (let i = 0; i < density; i++) {
            const angle = Math.random() * Math.PI * 2;
            const r = Math.random() * radius;
            const px = Math.round(x + r * Math.cos(angle));
            const py = Math.round(y + r * Math.sin(angle));
            targetCtx.fillRect(px, py, 1, 1);
          }
        };

        const drawRoundRect = (
          targetCtx: CanvasRenderingContext2D,
          x: number,
          y: number,
          w: number,
          h: number,
          r: number,
          shouldFill: boolean = false
        ) => {
          let rx = x;
          let ry = y;
          let rw = w;
          let rh = h;
          if (rw < 0) { rx += rw; rw = Math.abs(rw); }
          if (rh < 0) { ry += rh; rh = Math.abs(rh); }
          const corner = Math.min(r, rw / 2, rh / 2);
          targetCtx.beginPath();
          targetCtx.moveTo(rx + corner, ry);
          targetCtx.lineTo(rx + rw - corner, ry);
          targetCtx.quadraticCurveTo(rx + rw, ry, rx + rw, ry + corner);
          targetCtx.lineTo(rx + rw, ry + rh - corner);
          targetCtx.quadraticCurveTo(rx + rw, ry + rh, rx + rw - corner, ry + rh);
          targetCtx.lineTo(rx + corner, ry + rh);
          targetCtx.quadraticCurveTo(rx, ry + rh, rx, ry + rh - corner);
          targetCtx.lineTo(rx, ry + corner);
          targetCtx.quadraticCurveTo(rx, ry, rx + corner, ry);
          targetCtx.closePath();
          if (shouldFill) targetCtx.fill();
          targetCtx.stroke();
        };

        const PALETTE = [
          '#000000', '#7b7b7b', '#800000', '#808000', '#008000', '#008080', '#000080', '#800080', '#808040', '#004040', '#0080ff', '#004080', '#8000ff', '#804000',
          '#ffffff', '#c0c0c0', '#ff0000', '#ffff00', '#00ff00', '#00ffff', '#0000ff', '#ff00ff', '#ffff80', '#00ff80', '#80ffff', '#7f9db9', '#ff0080', '#ff8040'
        ];

        body.innerHTML = `
          <div class="paint-container" style="background-color:#ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;height:100%;display:flex;flex-direction:column;font-family:DejaVu Sans,sans-serif;font-size:11px;color:#000000;user-select:none;">
            <!-- Menu Bar -->
            <div class="paint-menubar" style="display:flex;gap:12px;padding:2px 8px;border:1px solid #ece9d8;border-bottom:1px solid #7f9db9;box-sizing:border-box;background-color:#ece9d8;color:#000000;position:relative;">
              <div class="paint-menu-item" id="paint-menu-file" style="cursor:pointer;position:relative;">
                <u>F</u>ile
                <div class="paint-dropdown" id="paint-file-dropdown" style="display:none;position:absolute;top:18px;left:0;background-color:#ffffff;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;min-width:140px;z-index:999;padding:2px 0;color:#000000;">
                  <div class="paint-menu-action" id="paint-act-new" style="padding:3px 12px;cursor:pointer;">New <span style="float:right;color:#888;">Ctrl+N</span></div>
                  <div class="paint-menu-action" id="paint-act-open" style="padding:3px 12px;cursor:pointer;">Open... <span style="float:right;color:#888;">Ctrl+O</span></div>
                  <div class="paint-menu-action" id="paint-act-save" style="padding:3px 12px;cursor:pointer;">Save <span style="float:right;color:#888;">Ctrl+S</span></div>
                  <div class="paint-menu-action" id="paint-act-saveas" style="padding:3px 12px;cursor:pointer;">Save As...</div>
                  <div style="height:1px;background:#e5e7eb;margin:2px 0;"></div>
                  <div class="paint-menu-action" id="paint-act-exit" style="padding:3px 12px;cursor:pointer;">Exit</div>
                </div>
              </div>
              <div class="paint-menu-item" id="paint-menu-edit" style="cursor:pointer;position:relative;">
                <u>E</u>dit
                <div class="paint-dropdown" id="paint-edit-dropdown" style="display:none;position:absolute;top:18px;left:0;background-color:#ffffff;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;min-width:140px;z-index:999;padding:2px 0;color:#000000;">
                  <div class="paint-menu-action" id="paint-act-undo" style="padding:3px 12px;cursor:pointer;">Undo <span style="float:right;color:#888;">Ctrl+Z</span></div>
                  <div class="paint-menu-action" id="paint-act-redo" style="padding:3px 12px;cursor:pointer;">Redo <span style="float:right;color:#888;">Ctrl+Y</span></div>
                  <div style="height:1px;background:#e5e7eb;margin:2px 0;"></div>
                  <div class="paint-menu-action" id="paint-act-clear" style="padding:3px 12px;cursor:pointer;">Clear Image</div>
                </div>
              </div>
              <span class="paint-menu-item" style="cursor:pointer;"><u>V</u>iew</span>
              <span class="paint-menu-item" style="cursor:pointer;"><u>I</u>mage</span>
              <span class="paint-menu-item" style="cursor:pointer;"><u>C</u>olors</span>
              <span class="paint-menu-item" style="cursor:pointer;"><u>H</u>elp</span>
            </div>

            <!-- Workspace: Sidebar Tools + Canvas Area -->
            <div class="paint-workspace" style="flex:1;min-height:0;display:flex;border-bottom:1px solid #7f9db9;background-color:#ece9d8;box-sizing:border-box;">
              <!-- Left Tool Palette (Cobalt 16 Tools) -->
              <div class="paint-sidebar" style="width:58px;flex:0 0 58px;background-color:#ece9d8;border-right:1px solid #7f9db9;padding:4px 2px;box-sizing:border-box;">
                <table style="border-collapse:collapse;width:52px;margin:0 auto;">
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="freeSelect" title="Free-Form Select" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintFreeSelect}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="select" title="Select" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintSelect}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="eraser" title="Eraser/Color Eraser" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintEraser}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="fill" title="Fill With Color" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintFill}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="picker" title="Pick Color" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintPicker}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="magnifier" title="Magnifier (1x/2x)" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintMagnifier}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn active" data-tool="pencil" title="Pencil" style="width:24px;height:24px;border:2px solid;border-color:#7b7b7b #ffffff #ffffff #7b7b7b;border-radius: 0;background-color:#ffffff;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintPencil}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="brush" title="Brush" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintBrush}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="airbrush" title="Airbrush" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintAirbrush}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="text" title="Text" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintText}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="line" title="Line" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintLine}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="curve" title="Curve" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintCurve}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="rect" title="Rectangle" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintRect}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="polygon" title="Polygon" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintPolygon}</button></td>
                  </tr>
                  <tr>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="ellipse" title="Ellipse" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintEllipse}</button></td>
                    <td style="padding:1px;"><button class="paint-tool-btn" data-tool="roundRect" title="Rounded Rectangle" style="width:24px;height:24px;border:1px solid #7f9db9;border-radius: 0;background-color:#ece9d8;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;">${SVG_ICONS.paintRoundRect}</button></td>
                  </tr>
                </table>
                <!-- Cobalt Tool Options Box -->
                <div style="margin:6px auto 0;width:48px;border:1px inset #7f9db9;background:#ffffff;padding:3px 2px;display:flex;flex-direction:column;gap:3px;align-items:center;">
                  <div class="paint-size-opt" data-size="1" title="1px Line" style="width:38px;height:7px;display:flex;align-items:center;justify-content:center;cursor:pointer;"><div style="width:32px;height:1px;background:#000000;"></div></div>
                  <div class="paint-size-opt" data-size="2" title="2px Line" style="width:38px;height:7px;background:#316ac5;display:flex;align-items:center;justify-content:center;cursor:pointer;"><div style="width:32px;height:2px;background:#ffffff;"></div></div>
                  <div class="paint-size-opt" data-size="4" title="4px Line" style="width:38px;height:8px;display:flex;align-items:center;justify-content:center;cursor:pointer;"><div style="width:32px;height:4px;background:#000000;"></div></div>
                  <div class="paint-size-opt" data-size="8" title="8px Brush" style="width:38px;height:10px;display:flex;align-items:center;justify-content:center;cursor:pointer;"><div style="width:32px;height:7px;background:#000000;"></div></div>
                  <button id="paint-fill-mode-btn" title="Toggle Shape Outline vs Solid Fill" style="width:42px;height:15px;font-size:8.5px;border:1px solid #7f9db9;background:#ece9d8;cursor:pointer;padding:0;margin-top:2px;">Outline</button>
                </div>
              </div>

              <!-- Main Canvas Frame -->
              <div id="paint-canvas-wrapper" style="flex:1;min-width:0;min-height:0;background-color:#808080;border:1px solid #606060;border-radius: 0;box-shadow: none;box-sizing:border-box;padding:6px;display:flex;align-items:flex-start;justify-content:flex-start;overflow:auto;">
                <div id="paint-canvas-stage" style="position:relative;display:inline-block;line-height:0;">
                  <canvas id="paint-canvas" width="430" height="260" style="width:430px;height:260px;background-color:#ffffff;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;cursor:crosshair;display:block;"></canvas>
                  <div id="paint-selection-marquee" style="display:none;position:absolute;left:0;top:0;width:0;height:0;border:1px dashed #000000;outline:1px dashed #ffffff;pointer-events:none;box-sizing:border-box;z-index:5;"></div>
                </div>
              </div>
            </div>

            <!-- Bottom Color Palette Bar -->
            <div class="paint-palette" style="height:44px;background-color:#ece9d8;border:1px solid #ece9d8;border-bottom:1px solid #7f9db9;box-sizing:border-box;display:flex;align-items:center;padding:4px 8px;gap:10px;">
              <div style="width:30px;height:30px;position:relative;border:1px solid #7f9db9;border-radius: 0;background-color:#ffffff;box-sizing:border-box;flex-shrink:0;">
                <div id="paint-bg-color-preview" style="position:absolute;right:2px;bottom:2px;width:16px;height:16px;background-color:${fillColor};border:1px solid #000;border-radius: 0;box-shadow: none;"></div>
                <div id="paint-fg-color-preview" style="position:absolute;left:2px;top:2px;width:16px;height:16px;background-color:${strokeColor};border:1px solid #000;border-radius: 0;box-shadow: none;"></div>
              </div>

              <div style="border:1px solid #7f9db9;border-radius: 0;padding:1px;background-color:#ffffff;box-sizing:border-box;">
                <table style="border-collapse:collapse;margin:0;padding:0;">
                  <tr>
                    ${PALETTE.slice(0, 14).map(color => `
                      <td style="padding:1px;margin:0;">
                        <div class="paint-swatch" data-color="${color}" style="width:14px;height:14px;background-color:${color};border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;cursor:pointer;overflow:hidden;"><div style="width:0;height:0;border:6px solid ${color};pointer-events:none;"></div></div>
                      </td>
                    `).join('')}
                  </tr>
                  <tr>
                    ${PALETTE.slice(14, 28).map(color => `
                      <td style="padding:1px;margin:0;">
                        <div class="paint-swatch" data-color="${color}" style="width:14px;height:14px;background-color:${color};border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;cursor:pointer;overflow:hidden;"><div style="width:0;height:0;border:6px solid ${color};pointer-events:none;"></div></div>
                      </td>
                    `).join('')}
                  </tr>
                </table>
              </div>
            </div>

            <!-- Status Bar -->
            <div class="paint-statusbar" style="height:22px;background-color:#ece9d8;border:1px solid #ece9d8;border-top:1px solid #d4d0c8;box-sizing:border-box;display:flex;align-items:center;padding:0 8px;font-size:10px;color:#475569;gap:10px;">
              <span id="paint-status-info" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">Ready (1x)</span>
              <span style="color:#334155;">File/Text:</span>
              <input id="paint-inline-input" type="text" value="/mnt/exfat/drawing.png" style="width:135px;height:16px;font-size:10px;border:1px solid #7f9db9;background:#ffffff;color:#111827;padding:0 4px;" />
              <span id="paint-status-coords" style="min-width:76px;font-variant-numeric:tabular-nums;text-align:right;">0, 0 px</span>
            </div>
          </div>
        `;

        const canvas = body.querySelector('#paint-canvas') as HTMLCanvasElement;
        const ctx = canvas.getContext('2d')!;
        const marqueeEl = body.querySelector('#paint-selection-marquee') as HTMLElement | null;
        const fgPreview = body.querySelector('#paint-fg-color-preview') as HTMLElement;
        const bgPreview = body.querySelector('#paint-bg-color-preview') as HTMLElement;
        const coordsEl = body.querySelector('#paint-status-coords') as HTMLElement;
        const statusInfoEl = body.querySelector('#paint-status-info') as HTMLElement;
        const inlineInputEl = body.querySelector('#paint-inline-input') as HTMLInputElement;
        const toolBtns = body.querySelectorAll('.paint-tool-btn');
        hydrateServoToolIcons(body, '.paint-tool-btn', '#ece9d8');
        const swatches = body.querySelectorAll('.paint-swatch');

        const hideMarquee = () => {
          if (marqueeEl) marqueeEl.style.display = 'none';
        };

        const applyCanvasZoom = (nextZoom: 1 | 2) => {
          zoomFactor = nextZoom;
          canvas.style.width = `${canvas.width * zoomFactor}px`;
          canvas.style.height = `${canvas.height * zoomFactor}px`;
          canvas.style.imageRendering = zoomFactor > 1 ? 'pixelated' : 'auto';
          hideMarquee();
          if (statusInfoEl) {
            statusInfoEl.textContent = `Canvas zoom: ${zoomFactor}x (${canvas.width}x${canvas.height}px)`;
          }
        };

        const getCanvasPoint = (e: MouseEvent): { x: number; y: number } => {
          const rect = canvas.getBoundingClientRect();
          const rawX = Math.floor((e.clientX - rect.left) / zoomFactor);
          const rawY = Math.floor((e.clientY - rect.top) / zoomFactor);
          return {
            x: Math.max(0, Math.min(canvas.width - 1, rawX)),
            y: Math.max(0, Math.min(canvas.height - 1, rawY)),
          };
        };

        const updateWindowTitle = (filePath: string) => {
          const win = wm.getWindow(AppId.Paint);
          const fileName = filePath.split('/').pop() || 'untitled';
          const nextTitle = `${fileName} - PixelPaint`;
          if (win) {
            win.title = nextTitle;
            const titleSpan = win.element.querySelector('.window-title > span:last-child') || win.element.querySelector('.window-title span');
            if (titleSpan) titleSpan.textContent = nextTitle;
            const tbTitle = win.taskbarButton?.querySelector('span:last-child');
            if (tbTitle) tbTitle.textContent = nextTitle;
          }
        };

        const pushUndo = () => {
          try {
            if (typeof ctx.getImageData === 'function') {
              const snap = ctx.getImageData(0, 0, canvas.width, canvas.height);
              if (snap) {
                undoStack.push(snap);
                if (undoStack.length > 16) undoStack.shift();
                redoStack.length = 0;
              }
            }
          } catch (err) {
            console.debug('[PixelPaint] Undo snapshot unavailable:', err);
          }
        };

        const drawWelcomeScene = () => {
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.fillStyle = '#e0f2fe';
          ctx.fillRect(14, 14, 402, 165);
          ctx.fillStyle = '#fde047';
          ctx.beginPath();
          ctx.arc(365, 50, 22, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = '#64748b';
          ctx.beginPath();
          ctx.moveTo(40, 179);
          ctx.lineTo(145, 58);
          ctx.lineTo(250, 179);
          ctx.fill();
          ctx.fillStyle = '#475569';
          ctx.beginPath();
          ctx.moveTo(170, 179);
          ctx.lineTo(285, 42);
          ctx.lineTo(395, 179);
          ctx.fill();
          ctx.fillStyle = '#22c55e';
          ctx.fillRect(14, 175, 402, 34);
          ctx.strokeStyle = '#0284c7';
          ctx.lineWidth = 2;
          ctx.strokeRect(14, 14, 402, 195);
        };

        drawWelcomeScene();

        body.querySelectorAll('.paint-size-opt').forEach(opt => {
          (opt as HTMLElement).onclick = () => {
            strokeSize = parseInt((opt as HTMLElement).getAttribute('data-size') || '2', 10);
            body.querySelectorAll('.paint-size-opt').forEach(o => {
              const rowEl = o as HTMLElement;
              const isSel = o === opt;
              if (isSel) {
                applySolidSurface(rowEl, '#316ac5');
              } else {
                rowEl.style.backgroundImage = '';
                rowEl.style.backgroundColor = 'transparent';
              }
              const inner = rowEl.firstElementChild as HTMLElement | null;
              if (inner) applySolidSurface(inner, isSel ? '#ffffff' : '#000000');
            });
          };
        });

        const fillModeBtn = body.querySelector('#paint-fill-mode-btn') as HTMLElement | null;
        if (fillModeBtn) {
          fillModeBtn.onclick = () => {
            fillShapes = !fillShapes;
            fillModeBtn.textContent = fillShapes ? 'Solid Fill' : 'Outline';
            applySolidSurface(fillModeBtn, fillShapes ? '#316ac5' : '#ece9d8');
            fillModeBtn.style.color = fillShapes ? '#ffffff' : '#000000';
          };
        }

        const syncCanvasCursor = (tool: PaintTool): void => {
          canvas.style.cursor =
            tool === 'magnifier'
              ? 'zoom-in'
              : tool === 'text'
              ? 'text'
              : tool === 'picker'
              ? 'cell'
              : 'crosshair';
        };
        syncCanvasCursor(currentTool);

        // Tool selection
        toolBtns.forEach(btn => {
          (btn as HTMLElement).onclick = () => {
            const nextTool = btn.getAttribute('data-tool') as PaintTool;
            toolBtns.forEach(b => {
              const btnEl = b as HTMLElement;
              applySolidSurface(btnEl, '#ece9d8');
              btnEl.style.border = '1px solid #7f9db9';
              refreshServoToolIconBg(btnEl, '#ece9d8');
            });
            const activeBtn = btn as HTMLElement;
            applySolidSurface(activeBtn, '#ffffff');
            activeBtn.style.border = '2px solid';
            activeBtn.style.borderColor = '#7b7b7b #ffffff #ffffff #7b7b7b';
            refreshServoToolIconBg(activeBtn, '#ffffff');
            if (nextTool !== 'select' && nextTool !== 'freeSelect') {
              hideMarquee();
            }
            if (nextTool === 'magnifier') {
              applyCanvasZoom(zoomFactor === 1 ? 2 : 1);
            }
            currentTool = nextTool;
            syncCanvasCursor(nextTool);
          };
        });

        // Color swatches
        swatches.forEach(sw => {
          const color = sw.getAttribute('data-color')!;
          (sw as HTMLElement).onclick = () => {
            strokeColor = color;
            applySolidSurface(fgPreview, color);
            AUDIO_ENGINE.playClick();
          };
          (sw as HTMLElement).oncontextmenu = (e) => {
            e.preventDefault();
            e.stopPropagation();
            fillColor = color;
            applySolidSurface(bgPreview, color);
            AUDIO_ENGINE.playClick();
          };
        });
        canvas.oncontextmenu = (e) => {
          e.preventDefault();
          e.stopPropagation();
        };

        let snapshot: ImageData | null = null;
        let lastX = 0;
        let lastY = 0;

        canvas.onmousedown = (e) => {
          e.preventDefault();
          const pt = getCanvasPoint(e);
          startX = pt.x;
          startY = pt.y;
          lastX = pt.x;
          lastY = pt.y;

          if (currentTool === 'magnifier') {
            applyCanvasZoom(zoomFactor === 1 ? 2 : 1);
            return;
          }

          if (currentTool === 'select' || currentTool === 'freeSelect') {
            isDrawing = true;
            if (marqueeEl) {
              marqueeEl.style.display = 'block';
              marqueeEl.style.left = `${startX * zoomFactor}px`;
              marqueeEl.style.top = `${startY * zoomFactor}px`;
              marqueeEl.style.width = '0px';
              marqueeEl.style.height = '0px';
            }
            return;
          }

          hideMarquee();
          isDrawing = true;

          if (currentTool === 'pencil' || currentTool === 'brush' || currentTool === 'eraser') {
            pushUndo();
            const dotSize =
              currentTool === 'eraser'
                ? Math.max(8, strokeSize * 3)
                : currentTool === 'brush'
                ? Math.max(4, strokeSize * 2)
                : Math.max(1, strokeSize);
            ctx.fillStyle = currentTool === 'eraser' ? (fillColor || '#ffffff') : strokeColor;
            ctx.fillRect(Math.floor(startX - dotSize / 2), Math.floor(startY - dotSize / 2), dotSize, dotSize);
            ctx.lineCap = currentTool === 'eraser' ? 'square' : 'round';
            ctx.beginPath();
            ctx.moveTo(startX, startY);
          } else if (currentTool === 'airbrush') {
            pushUndo();
            sprayAirbrush(ctx, startX, startY, strokeColor);
          } else if (currentTool === 'fill') {
            pushUndo();
            floodFillCanvas(ctx, canvas, startX, startY, strokeColor);
            isDrawing = false;
          } else if (currentTool === 'picker') {
            try {
              const pixel = ctx.getImageData(startX, startY, 1, 1).data;
              const hex = `#${((1 << 24) + (pixel[0] << 16) + (pixel[1] << 8) + pixel[2]).toString(16).slice(1)}`;
              strokeColor = hex;
              applySolidSurface(fgPreview, hex);
            } catch (err) {
              console.error('[PixelPaint] Color pick failed:', err);
            }
            isDrawing = false;
          } else if (currentTool === 'text') {
            pushUndo();
            const rawVal = inlineInputEl ? inlineInputEl.value.trim() : '';
            const txt = (rawVal && !rawVal.startsWith('/')) ? rawVal : 'HR-OS PixelPaint';
            ctx.font = '12px DejaVu Sans, sans-serif';
            ctx.fillStyle = strokeColor;
            ctx.fillText(txt, startX, startY);
            if (statusInfoEl) statusInfoEl.textContent = `Stamped text "${txt}" at (${startX}, ${startY})`;
            isDrawing = false;
          } else {
            pushUndo();
            snapshot = ctx.getImageData(0, 0, canvas.width, canvas.height);
          }
        };

        canvas.onmousemove = (e) => {
          const pt = getCanvasPoint(e);
          const curX = pt.x;
          const curY = pt.y;

          if (coordsEl) coordsEl.textContent = `${curX}, ${curY} px`;
          if (!isDrawing) return;

          if (currentTool === 'select' || currentTool === 'freeSelect') {
            if (marqueeEl) {
              const leftPx = Math.min(startX, curX) * zoomFactor;
              const topPx = Math.min(startY, curY) * zoomFactor;
              const wPx = Math.abs(curX - startX) * zoomFactor;
              const hPx = Math.abs(curY - startY) * zoomFactor;
              marqueeEl.style.left = `${leftPx}px`;
              marqueeEl.style.top = `${topPx}px`;
              marqueeEl.style.width = `${wPx}px`;
              marqueeEl.style.height = `${hPx}px`;
            }
            if (statusInfoEl) {
              statusInfoEl.textContent = `Selection: ${Math.abs(curX - startX)}x${Math.abs(curY - startY)} px`;
            }
            return;
          }

          if (currentTool === 'pencil') {
            ctx.strokeStyle = strokeColor;
            ctx.lineWidth = Math.max(1, strokeSize);
            ctx.lineCap = 'round';
            ctx.beginPath();
            ctx.moveTo(lastX, lastY);
            ctx.lineTo(curX, curY);
            ctx.stroke();
            lastX = curX;
            lastY = curY;
          } else if (currentTool === 'brush') {
            ctx.strokeStyle = strokeColor;
            ctx.lineWidth = Math.max(4, strokeSize * 2);
            ctx.lineCap = 'round';
            ctx.beginPath();
            ctx.moveTo(lastX, lastY);
            ctx.lineTo(curX, curY);
            ctx.stroke();
            lastX = curX;
            lastY = curY;
          } else if (currentTool === 'airbrush') {
            sprayAirbrush(ctx, curX, curY, strokeColor);
          } else if (currentTool === 'eraser') {
            ctx.strokeStyle = fillColor || '#ffffff';
            ctx.lineWidth = Math.max(8, strokeSize * 3);
            ctx.lineCap = 'square';
            ctx.beginPath();
            ctx.moveTo(lastX, lastY);
            ctx.lineTo(curX, curY);
            ctx.stroke();
            lastX = curX;
            lastY = curY;
          } else if (snapshot && (
            currentTool === 'line' ||
            currentTool === 'curve' ||
            currentTool === 'rect' ||
            currentTool === 'polygon' ||
            currentTool === 'ellipse' ||
            currentTool === 'roundRect'
          )) {
            ctx.putImageData(snapshot, 0, 0);
            ctx.strokeStyle = strokeColor;
            ctx.fillStyle = fillColor;
            ctx.lineWidth = Math.max(1, strokeSize);

            if (currentTool === 'line') {
              ctx.beginPath();
              ctx.moveTo(startX, startY);
              ctx.lineTo(curX, curY);
              ctx.stroke();
            } else if (currentTool === 'curve') {
              const mx = (startX + curX) / 2;
              const my = (startY + curY) / 2;
              const dx = curX - startX;
              const dy = curY - startY;
              ctx.beginPath();
              ctx.moveTo(startX, startY);
              ctx.quadraticCurveTo(mx - dy * 0.3, my + dx * 0.3, curX, curY);
              ctx.stroke();
            } else if (currentTool === 'polygon') {
              const cx = (startX + curX) / 2;
              const cy = (startY + curY) / 2;
              const rx = Math.max(2, Math.abs(curX - startX) / 2);
              const ry = Math.max(2, Math.abs(curY - startY) / 2);
              ctx.beginPath();
              for (let i = 0; i < 5; i++) {
                const a = -Math.PI / 2 + (i * Math.PI * 2) / 5;
                const vx = cx + Math.cos(a) * rx;
                const vy = cy + Math.sin(a) * ry;
                if (i === 0) ctx.moveTo(vx, vy);
                else ctx.lineTo(vx, vy);
              }
              ctx.closePath();
              if (fillShapes) ctx.fill();
              ctx.stroke();
            } else if (currentTool === 'rect') {
              if (fillShapes) ctx.fillRect(startX, startY, curX - startX, curY - startY);
              ctx.strokeRect(startX, startY, curX - startX, curY - startY);
            } else if (currentTool === 'roundRect') {
              drawRoundRect(ctx, startX, startY, curX - startX, curY - startY, 8, fillShapes);
            } else if (currentTool === 'ellipse') {
              ctx.beginPath();
              const rx = Math.abs(curX - startX) / 2;
              const ry = Math.abs(curY - startY) / 2;
              const cx = Math.min(startX, curX) + rx;
              const cy = Math.min(startY, curY) + ry;
              ctx.ellipse(cx, cy, Math.max(0.1, rx), Math.max(0.1, ry), 0, 0, Math.PI * 2);
              if (fillShapes) ctx.fill();
              ctx.stroke();
            }
          }
        };

        const onWindowMouseUp = () => {
          if (isDrawing) {
            isDrawing = false;
            snapshot = null;
          }
        };
        window.addEventListener('mouseup', onWindowMouseUp);

        // File & Edit Menu Operations
        const menuFile = body.querySelector('#paint-menu-file') as HTMLElement;
        const dropdown = body.querySelector('#paint-file-dropdown') as HTMLElement;
        const menuEdit = body.querySelector('#paint-menu-edit') as HTMLElement | null;
        const editDropdown = body.querySelector('#paint-edit-dropdown') as HTMLElement | null;
        const actNew = body.querySelector('#paint-act-new') as HTMLElement;
        const actOpen = body.querySelector('#paint-act-open') as HTMLElement;
        const actSave = body.querySelector('#paint-act-save') as HTMLElement;
        const actSaveAs = body.querySelector('#paint-act-saveas') as HTMLElement;
        const actExit = body.querySelector('#paint-act-exit') as HTMLElement;
        const actUndo = body.querySelector('#paint-act-undo') as HTMLElement | null;
        const actRedo = body.querySelector('#paint-act-redo') as HTMLElement | null;
        const actClear = body.querySelector('#paint-act-clear') as HTMLElement | null;

        let currentFilePath = '/mnt/exfat/drawing.png';

        const toggleDropdown = (show?: boolean) => {
          if (!dropdown) return;
          const isShown = dropdown.style.display === 'block';
          const nextShow = show !== undefined ? show : !isShown;
          dropdown.style.display = nextShow ? 'block' : 'none';
          menuFile?.classList.toggle('menu-open', nextShow);
          if (nextShow && editDropdown) {
            editDropdown.style.display = 'none';
            menuEdit?.classList.remove('menu-open');
          }
        };

        const toggleEditDropdown = (show?: boolean) => {
          if (!editDropdown) return;
          const isShown = editDropdown.style.display === 'block';
          const nextShow = show !== undefined ? show : !isShown;
          editDropdown.style.display = nextShow ? 'block' : 'none';
          menuEdit?.classList.toggle('menu-open', nextShow);
          if (nextShow && dropdown) {
            dropdown.style.display = 'none';
            menuFile?.classList.remove('menu-open');
          }
        };

        if (menuFile) {
          menuFile.onmouseenter = () => {
            if (editDropdown?.style.display === 'block') toggleDropdown(true);
          };
          menuFile.onclick = (e) => {
            e.stopPropagation();
            toggleDropdown();
          };
        }

        if (menuEdit) {
          menuEdit.onmouseenter = () => {
            if (dropdown?.style.display === 'block') toggleEditDropdown(true);
          };
          menuEdit.onclick = (e) => {
            e.stopPropagation();
            toggleEditDropdown();
          };
        }

        const onDocClosePaintMenus = (ev: Event) => {
          const tgt = ev.target as HTMLElement | null;
          if (tgt && typeof tgt.closest === 'function' && tgt.closest('.paint-menubar')) return;
          toggleDropdown(false);
          toggleEditDropdown(false);
        };
        body.addEventListener('click', onDocClosePaintMenus);
        if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
          document.addEventListener('mousedown', onDocClosePaintMenus, true);
        }

        body.querySelectorAll('.paint-menu-action').forEach(item => {
          const el = item as HTMLElement;
          el.onmouseenter = () => { el.style.background = '#316ac5'; el.style.color = '#ffffff'; };
          el.onmouseleave = () => { el.style.background = 'transparent'; el.style.color = '#000000'; };
        });

        const newImage = () => {
          hideMarquee();
          pushUndo();
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          currentFilePath = '/mnt/exfat/drawing.png';
          updateWindowTitle('untitled');
          wm.notify('Created new blank canvas', 'info', 'PixelPaint');
        };

        const saveImage = (path: string = currentFilePath) => {
          try {
            hideMarquee();
            const dataUrl = canvas.toDataURL('image/png');
            const hostSdk = window.hrOs;
            if (hostSdk && hostSdk.fs && typeof hostSdk.fs.writeFile === 'function') {
              hostSdk.fs.writeFile(path, dataUrl);
            } else {
              EXFAT_SERVICE.writeFile(path, dataUrl);
            }
            currentFilePath = path;
            if (inlineInputEl) inlineInputEl.value = path;
            updateWindowTitle(path);
            wm.notify(`Saved drawing to ${path}`, 'success', 'PixelPaint');
          } catch (err) {
            console.error('[PixelPaint] Save failed:', err);
            wm.notify(`Failed to save: ${err}`, 'error', 'PixelPaint');
          }
        };

        const openImage = (path: string = currentFilePath) => {
          try {
            hideMarquee();
            const hostSdk = window.hrOs;
            let content: string | null = null;
            if (hostSdk && hostSdk.fs && typeof hostSdk.fs.readFile === 'function') {
              content = hostSdk.fs.readFile(path);
            } else {
              content = EXFAT_SERVICE.readFile(path);
            }
            if (!content) {
              wm.notify(`File not found: ${path}`, 'warning', 'PixelPaint');
              return;
            }
            const trimmedUrl = String(content).trim();
            if (!isValidPaintImageDataUrl(trimmedUrl)) {
              wm.notify(`Rejected invalid image data in ${path} (expected data:image/ URL)`, 'error', 'PixelPaint');
              return;
            }
            const img = new Image();
            img.onload = () => {
              pushUndo();
              ctx.clearRect(0, 0, canvas.width, canvas.height);
              ctx.drawImage(img, 0, 0);
              currentFilePath = path;
              if (inlineInputEl) inlineInputEl.value = path;
              updateWindowTitle(path);
              wm.notify(`Loaded ${path} into canvas`, 'success', 'PixelPaint');
            };
            img.onerror = () => {
              wm.notify(`Could not parse image from ${path}`, 'error', 'PixelPaint');
            };
            img.src = trimmedUrl;
          } catch (err) {
            console.error('[PixelPaint] Open failed:', err);
            wm.notify(`Failed to open: ${err}`, 'error', 'PixelPaint');
          }
        };

        if (args && args.length > 0 && args[0] && args[0].startsWith('/')) {
          openImage(args[0]);
        }

        if (actNew) actNew.onclick = () => { toggleDropdown(false); newImage(); };
        if (actOpen) {
          actOpen.onclick = () => {
            toggleDropdown(false);
            const target = (inlineInputEl && inlineInputEl.value.trim().startsWith('/'))
              ? inlineInputEl.value.trim()
              : currentFilePath;
            openImage(target);
          };
        }
        if (actSave) actSave.onclick = () => { toggleDropdown(false); saveImage(); };
        if (actSaveAs) {
          actSaveAs.onclick = () => {
            toggleDropdown(false);
            const target = (inlineInputEl && inlineInputEl.value.trim().startsWith('/'))
              ? inlineInputEl.value.trim()
              : currentFilePath;
            saveImage(target);
          };
        }
        if (actExit) actExit.onclick = () => { toggleDropdown(false); wm.closeWindow(AppId.Paint); };

        const undoAction = () => {
          if (undoStack.length > 0) {
            try {
              const cur = ctx.getImageData(0, 0, canvas.width, canvas.height);
              if (cur) redoStack.push(cur);
              const prev = undoStack.pop();
              if (prev) ctx.putImageData(prev, 0, 0);
              if (statusInfoEl) statusInfoEl.textContent = 'Undid last drawing action (Ctrl+Z)';
            } catch (err) {
              console.debug('[PixelPaint] Undo unavailable:', err);
            }
          }
        };

        const redoAction = () => {
          if (redoStack.length > 0) {
            try {
              const cur = ctx.getImageData(0, 0, canvas.width, canvas.height);
              if (cur) undoStack.push(cur);
              const next = redoStack.pop();
              if (next) ctx.putImageData(next, 0, 0);
              if (statusInfoEl) statusInfoEl.textContent = 'Redid drawing action (Ctrl+Y)';
            } catch (err) {
              console.debug('[PixelPaint] Redo unavailable:', err);
            }
          }
        };

        if (actUndo) actUndo.onclick = (e) => { e.stopPropagation(); toggleEditDropdown(false); undoAction(); };
        if (actRedo) actRedo.onclick = (e) => { e.stopPropagation(); toggleEditDropdown(false); redoAction(); };
        if (actClear) actClear.onclick = (e) => { e.stopPropagation(); toggleEditDropdown(false); newImage(); };

        body.querySelectorAll('.paint-menubar > span.paint-menu-item').forEach(menuSpan => {
          (menuSpan as HTMLElement).onclick = () => {
            const label = (menuSpan.textContent || '').trim().toLowerCase();
            if (label === 'view') {
              applyCanvasZoom(zoomFactor === 1 ? 2 : 1);
            } else if (label === 'image') {
              try {
                pushUndo();
                const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
                const d = imgData.data;
                for (let i = 0; i < d.length; i += 4) {
                  d[i] = 255 - d[i];
                  d[i + 1] = 255 - d[i + 1];
                  d[i + 2] = 255 - d[i + 2];
                }
                ctx.putImageData(imgData, 0, 0);
                wm.notify('Inverted canvas image colors', 'info', 'PixelPaint');
              } catch (err) {
                console.warn('[PixelPaint] Canvas color inversion failed:', err);
              }
            } else if (label === 'colors') {
              const tmp = strokeColor;
              strokeColor = fillColor;
              fillColor = tmp;
              applySolidSurface(fgPreview, strokeColor);
              applySolidSurface(bgPreview, fillColor);
              wm.notify(`Swapped foreground (${strokeColor}) and background (${fillColor}) colors`, 'info', 'PixelPaint');
            } else if (label === 'help') {
              wm.notify('Left-click swatch: Foreground | Right-click: Background | Magnifier: 1x/2x | Ctrl+Z: Undo', 'info', 'PixelPaint');
            }
          };
        });

        const onWindowKeyDown = (e: KeyboardEvent) => {
          const activeWin = wm.getActiveWindow();
          if (!activeWin || activeWin.id !== AppId.Paint) return;
          const focusEl =
            (e.target as HTMLElement | null) ||
            (typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null);
          const inTextField = Boolean(
            focusEl && (focusEl.tagName === 'INPUT' || focusEl.tagName === 'TEXTAREA' || focusEl.isContentEditable)
          );
          if (e.key === 'Escape') {
            toggleDropdown(false);
            toggleEditDropdown(false);
            hideMarquee();
            return;
          }
          if ((e.ctrlKey || e.metaKey) && (e.key === 'z' || e.key === 'Z')) {
            if (inTextField) return;
            e.preventDefault();
            undoAction();
          } else if ((e.ctrlKey || e.metaKey) && (e.key === 'y' || e.key === 'Y')) {
            if (inTextField) return;
            e.preventDefault();
            redoAction();
          } else if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
            e.preventDefault();
            saveImage();
          } else if ((e.ctrlKey || e.metaKey) && (e.key === 'o' || e.key === 'O')) {
            e.preventDefault();
            const target = (inlineInputEl && inlineInputEl.value.trim().startsWith('/'))
              ? inlineInputEl.value.trim()
              : currentFilePath;
            openImage(target);
          } else if ((e.ctrlKey || e.metaKey) && (e.key === 'n' || e.key === 'N')) {
            e.preventDefault();
            newImage();
          }
        };
        window.addEventListener('keydown', onWindowKeyDown);

        const winEl = winState?.element || (typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null);
        if (winEl) {
          PAINT_OPEN_FILE_HOOKS.set(winEl, (targetPath: string) => openImage(targetPath));
          WINDOW_CLOSE_HOOKS.set(winEl, () => {
            PAINT_OPEN_FILE_HOOKS.delete(winEl);
            window.removeEventListener('mouseup', onWindowMouseUp);
            window.removeEventListener('keydown', onWindowKeyDown);
            if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
              document.removeEventListener('mousedown', onDocClosePaintMenus, true);
            }
          });
        }
      }
    });
  }
};
