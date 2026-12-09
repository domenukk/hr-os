/**
 * HR-OS Frame-0 Geometric Inline SVG Icon Painter for Bare-Metal Servo
 * ====================================================================
 * Keeps canonical geometric inline SVG element primitives (`rect`, `line`,
 * `circle`, `ellipse`, `polygon`, `polyline`) in the DOM on standard desktop
 * browsers, and synchronously paints those exact primitives to HTML5 canvas on
 * bare-metal Servo so every HR-Code 6.0 toolbar/toolbox button and PixelPaint
 * 16-tool button renders on the very first frame without waiting for
 * asynchronous `ImageCache` decode.
 */

import { isStandardRgbBrowser, normalizeHexColor } from '../core/surface';

type SvgPrimitive =
  | {
      kind: 'rect';
      x: number;
      y: number;
      w: number;
      h: number;
      rx: number;
      fill: string;
      stroke: string;
      sw: number;
    }
  | {
      kind: 'line';
      x1: number;
      y1: number;
      x2: number;
      y2: number;
      stroke: string;
      sw: number;
    }
  | {
      kind: 'circle';
      cx: number;
      cy: number;
      r: number;
      fill: string;
      stroke: string;
      sw: number;
    }
  | {
      kind: 'ellipse';
      cx: number;
      cy: number;
      rx: number;
      ry: number;
      fill: string;
      stroke: string;
      sw: number;
    }
  | {
      kind: 'poly';
      closed: boolean;
      pts: ReadonlyArray<readonly [number, number]>;
      fill: string;
      stroke: string;
      sw: number;
    };

interface ParsedSvgGlyph {
  readonly viewW: number;
  readonly viewH: number;
  readonly outW: number;
  readonly outH: number;
  readonly primitives: readonly SvgPrimitive[];
}

const HOST_GLYPH_CACHE = new WeakMap<HTMLElement, ParsedSvgGlyph>();
let cachedServoCanvasSupport: boolean | null = null;

function canUseSynchronousServoCanvas(): boolean {
  if (isStandardRgbBrowser()) {
    return false;
  }
  if (cachedServoCanvasSupport !== null) {
    return cachedServoCanvasSupport;
  }
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
    cachedServoCanvasSupport = false;
    return false;
  }
  try {
    const probe = document.createElement('canvas');
    if (!probe || typeof probe.getContext !== 'function') {
      cachedServoCanvasSupport = false;
      return false;
    }
    const ctx = probe.getContext('2d');
    cachedServoCanvasSupport = Boolean(
      ctx &&
        typeof ctx.beginPath === 'function' &&
        typeof ctx.moveTo === 'function' &&
        typeof ctx.lineTo === 'function' &&
        typeof ctx.arc === 'function' &&
        typeof ctx.fillRect === 'function' &&
        typeof ctx.fill === 'function' &&
        typeof ctx.stroke === 'function'
    );
  } catch (err) {
    console.debug('[vs6_icons] Canvas probe unavailable:', err);
    cachedServoCanvasSupport = false;
  }
  return cachedServoCanvasSupport;
}

function numAttr(el: Element, name: string, fallback: number): number {
  const raw = el.getAttribute(name);
  if (!raw) return fallback;
  const parsed = parseFloat(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function strAttr(el: Element, name: string, fallback: string): string {
  const raw = el.getAttribute(name);
  return raw ? raw.trim() : fallback;
}

function parsePoints(raw: string): Array<readonly [number, number]> {
  const nums = raw
    .trim()
    .split(/[\s,]+/)
    .map(tok => parseFloat(tok))
    .filter(n => Number.isFinite(n));
  const out: Array<readonly [number, number]> = [];
  for (let i = 0; i + 1 < nums.length; i += 2) {
    out.push([nums[i], nums[i + 1]]);
  }
  return out;
}

function parseInlineSvgElement(svgEl: Element): ParsedSvgGlyph | null {
  const vbRaw = strAttr(svgEl, 'viewBox', '0 0 16 16').split(/[\s,]+/).map(Number);
  const viewW = vbRaw.length === 4 && vbRaw[2] > 0 ? vbRaw[2] : 16;
  const viewH = vbRaw.length === 4 && vbRaw[3] > 0 ? vbRaw[3] : 16;
  const outW = Math.max(8, Math.round(numAttr(svgEl, 'width', viewW)));
  const outH = Math.max(8, Math.round(numAttr(svgEl, 'height', viewH)));
  const primitives: SvgPrimitive[] = [];
  const children = svgEl.children;
  for (let i = 0; i < children.length; i++) {
    const ch = children[i];
    const tag = ch.tagName.toLowerCase();
    const fill = strAttr(ch, 'fill', '#000000');
    const stroke = strAttr(ch, 'stroke', 'none');
    const sw = numAttr(ch, 'stroke-width', 1);
    if (tag === 'rect') {
      const hasRx = ch.getAttribute('rx') !== null;
      const rectRx = Math.max(0, hasRx ? numAttr(ch, 'rx', 0) : numAttr(ch, 'ry', 0));
      primitives.push({
        kind: 'rect',
        x: numAttr(ch, 'x', 0),
        y: numAttr(ch, 'y', 0),
        w: Math.max(0, numAttr(ch, 'width', 0)),
        h: Math.max(0, numAttr(ch, 'height', 0)),
        rx: rectRx,
        fill,
        stroke,
        sw,
      });
    } else if (tag === 'line') {
      primitives.push({
        kind: 'line',
        x1: numAttr(ch, 'x1', 0),
        y1: numAttr(ch, 'y1', 0),
        x2: numAttr(ch, 'x2', 0),
        y2: numAttr(ch, 'y2', 0),
        stroke,
        sw,
      });
    } else if (tag === 'circle') {
      primitives.push({
        kind: 'circle',
        cx: numAttr(ch, 'cx', 0),
        cy: numAttr(ch, 'cy', 0),
        r: Math.max(0, numAttr(ch, 'r', 0)),
        fill,
        stroke,
        sw,
      });
    } else if (tag === 'ellipse') {
      primitives.push({
        kind: 'ellipse',
        cx: numAttr(ch, 'cx', 0),
        cy: numAttr(ch, 'cy', 0),
        rx: Math.max(0, numAttr(ch, 'rx', 0)),
        ry: Math.max(0, numAttr(ch, 'ry', 0)),
        fill,
        stroke,
        sw,
      });
    } else if (tag === 'polygon' || tag === 'polyline') {
      const pts = parsePoints(strAttr(ch, 'points', ''));
      if (pts.length >= 2) {
        primitives.push({ kind: 'poly', closed: tag === 'polygon', pts, fill, stroke, sw });
      }
    } else {
      return null;
    }
  }
  return primitives.length > 0 ? { viewW, viewH, outW, outH, primitives } : null;
}

function traceRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  rx: number
): void {
  const r = Math.max(0, Math.min(rx, w / 2, h / 2));
  ctx.beginPath();
  if (r <= 0.05) {
    ctx.rect(x, y, w, h);
    return;
  }
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + r);
  ctx.lineTo(x + w, y + h - r);
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  ctx.lineTo(x + r, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - r);
  ctx.lineTo(x, y + r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.closePath();
}

function fillAndStroke(
  ctx: CanvasRenderingContext2D,
  fill: string,
  stroke: string,
  sw: number,
  scale: number
): void {
  if (fill && fill !== 'none') {
    ctx.fillStyle = fill;
    ctx.fill();
  }
  if (stroke && stroke !== 'none' && sw > 0) {
    ctx.strokeStyle = stroke;
    ctx.lineWidth = Math.max(0.85, sw * scale);
    ctx.stroke();
  }
}

function paintGlyphCanvas(
  cvs: HTMLCanvasElement,
  glyph: ParsedSvgGlyph,
  bgHex: string
): void {
  const ctx = cvs.getContext('2d');
  if (!ctx) return;
  const sx = glyph.outW / glyph.viewW;
  const sy = glyph.outH / glyph.viewH;
  const scale = (sx + sy) * 0.5;
  ctx.clearRect(0, 0, glyph.outW, glyph.outH);
  if (bgHex) {
    ctx.fillStyle = bgHex;
    ctx.fillRect(0, 0, glyph.outW, glyph.outH);
  }
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  for (const p of glyph.primitives) {
    if (p.kind === 'rect') {
      traceRoundedRect(ctx, p.x * sx, p.y * sy, p.w * sx, p.h * sy, p.rx * scale);
      fillAndStroke(ctx, p.fill, p.stroke, p.sw, scale);
    } else if (p.kind === 'line') {
      if (p.stroke && p.stroke !== 'none') {
        ctx.beginPath();
        ctx.moveTo(p.x1 * sx, p.y1 * sy);
        ctx.lineTo(p.x2 * sx, p.y2 * sy);
        ctx.strokeStyle = p.stroke;
        ctx.lineWidth = Math.max(0.9, p.sw * scale);
        ctx.stroke();
      }
    } else if (p.kind === 'circle') {
      const radius = Math.max(0, p.r * scale);
      ctx.beginPath();
      ctx.arc(p.cx * sx, p.cy * sy, radius, 0, Math.PI * 2);
      fillAndStroke(ctx, p.fill, p.stroke, p.sw, scale);
    } else if (p.kind === 'ellipse') {
      const rx = Math.max(0, p.rx * sx);
      const ry = Math.max(0, p.ry * sy);
      ctx.beginPath();
      if (typeof ctx.ellipse === 'function') {
        ctx.ellipse(p.cx * sx, p.cy * sy, rx, ry, 0, 0, Math.PI * 2);
        fillAndStroke(ctx, p.fill, p.stroke, p.sw, scale);
      } else if (rx > 0 && ry > 0) {
        ctx.save();
        ctx.translate(p.cx * sx, p.cy * sy);
        ctx.scale(rx, ry);
        ctx.arc(0, 0, 1, 0, Math.PI * 2);
        ctx.restore();
        fillAndStroke(ctx, p.fill, p.stroke, p.sw, scale);
      }
    } else if (p.kind === 'poly') {
      ctx.beginPath();
      ctx.moveTo(p.pts[0][0] * sx, p.pts[0][1] * sy);
      for (let i = 1; i < p.pts.length; i++) {
        ctx.lineTo(p.pts[i][0] * sx, p.pts[i][1] * sy);
      }
      if (p.closed) ctx.closePath();
      fillAndStroke(ctx, p.fill, p.stroke, p.sw, scale);
    }
  }
}

const HEX_COLOR_TOKEN_RE = /#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/;
const RGB_FUNC_COLOR_RE =
  /\brgba?\(\s*(\d+(?:\.\d+)?)\s*(?:,\s*|\s+)(\d+(?:\.\d+)?)\s*(?:,\s*|\s+)(\d+(?:\.\d+)?)(?:\s*(?:,|\/)\s*(\d*\.?\d+))?\s*\)/i;
const STYLE_ATTR_BG_GLOBAL_RE = /(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)/gi;

function extractLastStyleAttrBgHex(styleAttr: string): string | null {
  STYLE_ATTR_BG_GLOBAL_RE.lastIndex = 0;
  let lastHex: string | null = null;
  let m: RegExpExecArray | null = STYLE_ATTR_BG_GLOBAL_RE.exec(styleAttr);
  while (m !== null) {
    const parsed = parseCssColorToHex(m[1]);
    if (parsed) {
      lastHex = parsed;
    }
    m = STYLE_ATTR_BG_GLOBAL_RE.exec(styleAttr);
  }
  return lastHex;
}

function clampByteHex(channel: string): string {
  const clamped = Math.max(0, Math.min(255, Math.round(parseFloat(channel))));
  return clamped.toString(16).padStart(2, '0');
}

function parseCssColorToHex(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const hexMatch = HEX_COLOR_TOKEN_RE.exec(raw);
  if (hexMatch) {
    return normalizeHexColor(hexMatch[0]);
  }
  const rgbMatch = RGB_FUNC_COLOR_RE.exec(raw);
  if (rgbMatch) {
    if (rgbMatch[4] !== undefined && parseFloat(rgbMatch[4]) <= 0) {
      return null;
    }
    return `#${clampByteHex(rgbMatch[1])}${clampByteHex(rgbMatch[2])}${clampByteHex(rgbMatch[3])}`;
  }
  return null;
}

function resolveButtonBgHex(host: HTMLElement, defaultBgHex: string): string {
  if (typeof host.getAttribute === 'function') {
    const solidHex = parseCssColorToHex(host.getAttribute('data-solid-hex'));
    if (solidHex) return solidHex;
  }
  if (host.style) {
    const bgColorHex = parseCssColorToHex(host.style.backgroundColor);
    if (bgColorHex) return bgColorHex;
    const bgShorthandHex = parseCssColorToHex(host.style.background);
    if (bgShorthandHex) return bgShorthandHex;
  }
  if (typeof host.getAttribute === 'function') {
    const styleAttr = host.getAttribute('style');
    const attrHex = styleAttr ? extractLastStyleAttrBgHex(styleAttr) : null;
    if (attrHex) return attrHex;
  }
  return defaultBgHex;
}

export function hydrateServoToolIcons(
  root: ParentNode,
  selector: string,
  defaultBgHex: string
): void {
  if (!canUseSynchronousServoCanvas()) return;
  const hosts = root.querySelectorAll(selector);
  for (let i = 0; i < hosts.length; i++) {
    const host = hosts[i] as HTMLElement;
    const svgEl = host.querySelector('svg');
    if (!svgEl) continue;
    const glyph = parseInlineSvgElement(svgEl);
    if (!glyph) continue;
    const cvs = document.createElement('canvas');
    cvs.width = glyph.outW;
    cvs.height = glyph.outH;
    cvs.setAttribute('data-servo-glyph', '1');
    cvs.style.cssText = `width:${glyph.outW}px;height:${glyph.outH}px;display:inline-block;vertical-align:middle;pointer-events:none;flex-shrink:0;`;
    paintGlyphCanvas(cvs, glyph, resolveButtonBgHex(host, defaultBgHex));
    if (svgEl.parentNode) {
      svgEl.parentNode.replaceChild(cvs, svgEl);
      HOST_GLYPH_CACHE.set(host, glyph);
    }
  }
}

export function refreshServoToolIconBg(host: HTMLElement | null, bgHex: string): void {
  if (!host) return;
  const glyph = HOST_GLYPH_CACHE.get(host);
  if (!glyph) return;
  const cvs = host.querySelector('canvas[data-servo-glyph="1"]') as HTMLCanvasElement | null;
  if (cvs) {
    paintGlyphCanvas(cvs, glyph, bgHex);
  }
}
