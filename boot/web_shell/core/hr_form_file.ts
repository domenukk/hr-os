/**
 * Structured `.frm` Visual Form Definition Serializer, Parser & HTML Renderer
 * =========================================================================
 * Keeps visual form layout in a dedicated `Form1.frm` file while `.hr` files
 * stay clean HR-Lang application metadata and event handler code-behind.
 */

import {
  VS6_SVG_ICONS,
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsFormControl,
  VsFormModel,
  createDefaultVsFormModel,
  findHrHandlerLine,
  getSelectedControlIds,
} from './hr_debugger_theme';
import { isStandardRgbBrowser } from './surface';
import { VFS_INSTANCE } from './vfs';
import { escapeHtmlFast } from './hr_syntax';

export enum HrNewProjectKind {
  BlankForm = 'blank_form',
  BlankScript = 'blank_script',
  CustomWebApp = 'custom_web',
}

export interface NewHrProjectOptions {
  kind?: HrNewProjectKind;
  projectName?: string;
  readFile?: (path: string) => unknown;
}

export interface NewHrProjectScaffold {
  kind: HrNewProjectKind;
  appId: string;
  title: string;
  hrPath: string;
  frmPath: string | null;
  frmContent: string | null;
  hrContent: string;
}

const VALID_CONTROL_KINDS = new Set<string>(Object.values(VsControlKind));

export function createBlankVsFormModel(
  appId: string = 'my_app',
  title: string = 'My App',
  subtitle: string = 'HR-OS Application'
): VsFormModel {
  return {
    appId,
    title,
    subtitle,
    category: 'Applications',
    width: 420,
    height: 300,
    canvasWidth: 340,
    canvasHeight: 204,
    bgColor: VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
    selectedControlId: 'Form1',
    removedControlIds: [],
    controls: [],
  };
}

function parseListOptions(rawCaption: string): string[] {
  const parts = String(rawCaption || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : ['Item 1'];
}

function parseProgressPercent(rawCaption: string): number {
  const m = /-?\d+/.exec(String(rawCaption || ''));
  const val = m ? parseInt(m[0], 10) : 50;
  return Math.max(0, Math.min(100, Number.isNaN(val) ? 50 : val));
}

function parseTimerIntervalMs(rawCaption: string): number {
  const m = /\d+/.exec(String(rawCaption || ''));
  const val = m ? parseInt(m[0], 10) : 1000;
  return Math.max(100, Math.min(60000, Number.isNaN(val) ? 1000 : val));
}

function sanitizeHexColor(raw: string | undefined, fallback: string): string {
  const val = String(raw || '').trim();
  return /^#[0-9a-fA-F]{3,8}$/.test(val) ? val : fallback;
}

function escapeFrmString(raw: string): string {
  return String(raw ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '')
    .replace(/\n/g, '\\n');
}

function unescapeFrmString(raw: string): string {
  return String(raw ?? '').replace(/\\([\\n"])/g, (_m, ch: string) => (ch === 'n' ? '\n' : ch));
}

function findMatchingFrmBrace(src: string, openBraceIdx: number): number {
  let depth = 0;
  let inQuotes = false;
  for (let i = openBraceIdx; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '\\') {
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (src.startsWith('~//~', i)) {
      const nl = src.indexOf('\n', i + 4);
      if (nl < 0) break;
      i = nl;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === '{') {
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

interface ParsedFrmControlBlock {
  readonly startIdx: number;
  readonly rawKind: string;
  readonly name: string;
  readonly body: string;
}

function isInsideFrmQuotes(src: string, targetIdx: number): boolean {
  let inQuotes = false;
  for (let i = 0; i < targetIdx; i++) {
    const ch = src[i];
    if (inQuotes && ch === '\\') {
      i++;
      continue;
    }
    if (!inQuotes && src.startsWith('~//~', i)) {
      const nl = src.indexOf('\n', i + 4);
      if (nl < 0 || nl >= targetIdx) return false;
      i = nl;
      continue;
    }
    if (ch === '"') inQuotes = !inQuotes;
  }
  return inQuotes;
}

function extractFrmControlBlocks(src: string): ParsedFrmControlBlock[] {
  const blocks: ParsedFrmControlBlock[] = [];
  const headRe = /\bcontrol\s+([A-Za-z0-9_]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/g;
  let cursor = 0;
  while (cursor < src.length) {
    headRe.lastIndex = cursor;
    const m = headRe.exec(src);
    if (!m) break;
    if (isInsideFrmQuotes(src, m.index)) {
      cursor = m.index + m[0].length;
      continue;
    }
    const openBraceIdx = m.index + m[0].length - 1;
    const closeBraceIdx = findMatchingFrmBrace(src, openBraceIdx);
    if (closeBraceIdx < 0) break;
    blocks.push({
      startIdx: m.index,
      rawKind: m[1],
      name: m[2],
      body: src.slice(openBraceIdx + 1, closeBraceIdx),
    });
    cursor = closeBraceIdx + 1;
  }
  return blocks;
}

/**
 * Serializes a `VsFormModel` into a clean, human-readable `.frm` form definition file.
 */
export function serializeFormModelToFrm(form: VsFormModel, formName: string = 'Form1'): string {
  const safeFormName = /^[A-Za-z_][A-Za-z0-9_]*$/.test(formName) ? formName : 'Form1';
  const lines: string[] = [
    `~//~ HR-Code 6.0 Visual Form Definition (${safeFormName}.frm)`,
    `form ${safeFormName} {`,
    `  AppId: "${escapeFrmString(form.appId || 'hr_counter')}"`,
    `  Caption: "${escapeFrmString(form.title || 'Form1')}"`,
    `  Subtitle: "${escapeFrmString(form.subtitle || 'HR-OS Visual Application')}"`,
    `  Category: "${escapeFrmString(form.category || 'Utilities')}"`,
    `  BackColor: "${sanitizeHexColor(form.bgColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT)}"`,
    `  Width: ${Math.max(240, Math.round(form.width || 460))}`,
    `  Height: ${Math.max(180, Math.round(form.height || 380))}`,
    `  CanvasWidth: ${Math.max(220, Math.round(form.canvasWidth || 320))}`,
    `  CanvasHeight: ${Math.max(150, Math.round(form.canvasHeight || 208))}`,
  ];

  for (const ctrl of form.controls) {
    lines.push('');
    lines.push(`  control ${ctrl.kind} ${ctrl.name} {`);
    lines.push(`    Id: "${escapeFrmString(ctrl.id)}"`);
    lines.push(`    Caption: "${escapeFrmString(ctrl.caption)}"`);
    lines.push(`    Left: ${Math.round(ctrl.x)}`);
    lines.push(`    Top: ${Math.round(ctrl.y)}`);
    lines.push(`    Width: ${Math.max(16, Math.round(ctrl.width))}`);
    lines.push(`    Height: ${Math.max(14, Math.round(ctrl.height))}`);
    lines.push(`    BackColor: "${sanitizeHexColor(ctrl.bgColor, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON)}"`);
    lines.push(`    ForeColor: "${sanitizeHexColor(ctrl.fgColor, VS6_THEME_CONSTANTS.INK_PRIMARY)}"`);
    if (ctrl.hrHandlerName) {
      lines.push(`    OnClick: "${escapeFrmString(ctrl.hrHandlerName)}"`);
    }
    if (typeof ctrl.deltaValue === 'number') {
      lines.push(`    Delta: ${ctrl.deltaValue}`);
    }
    lines.push('  }');
  }

  lines.push('}');
  return `${lines.join('\n')}\n`;
}

/**
 * Parses a `.frm` file back into a structured `VsFormModel`.
 */
export function parseFrmToFormModel(frmSource: string): VsFormModel | null {
  if (!frmSource || !/\bform\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(frmSource)) {
    return null;
  }
  const base = createDefaultVsFormModel();
  const strProp = (block: string, key: string): string | null => {
    const m = block.match(new RegExp(`\\b${key}\\s*:\\s*"((?:\\\\.|[^"\\\\])*)"`));
    return m ? unescapeFrmString(m[1]) : null;
  };
  const numProp = (block: string, key: string): number | null => {
    const m = block.match(new RegExp(`\\b${key}\\s*:\\s*(-?\\d+)`));
    return m ? parseInt(m[1], 10) : null;
  };

  const ctrlBlocks = extractFrmControlBlocks(frmSource);
  const headerBlock = ctrlBlocks.length > 0 ? frmSource.slice(0, ctrlBlocks[0].startIdx) : frmSource;

  const appId = strProp(headerBlock, 'AppId');
  const caption = strProp(headerBlock, 'Caption');
  const subtitle = strProp(headerBlock, 'Subtitle');
  const category = strProp(headerBlock, 'Category');
  const backColor = strProp(headerBlock, 'BackColor');
  const width = numProp(headerBlock, 'Width');
  const height = numProp(headerBlock, 'Height');
  const canvasWidth = numProp(headerBlock, 'CanvasWidth');
  const canvasHeight = numProp(headerBlock, 'CanvasHeight');

  if (appId) base.appId = appId;
  if (caption !== null) base.title = caption;
  if (subtitle !== null) base.subtitle = subtitle;
  if (category !== null) base.category = category;
  if (backColor) base.bgColor = sanitizeHexColor(backColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT);
  if (width !== null) base.width = Math.max(240, width);
  if (height !== null) base.height = Math.max(180, height);
  if (canvasWidth !== null) base.canvasWidth = Math.max(220, canvasWidth);
  if (canvasHeight !== null) base.canvasHeight = Math.max(150, canvasHeight);

  const controls: VsFormControl[] = [];
  for (const block of ctrlBlocks) {
    const rawKind = block.rawKind;
    const name = block.name;
    const body = block.body;
    const kind = VALID_CONTROL_KINDS.has(rawKind) ? (rawKind as VsControlKind) : VsControlKind.CommandButton;
    const id = strProp(body, 'Id') || `ctrl-${name.toLowerCase()}`;
    const ctrlCap = strProp(body, 'Caption') ?? name;
    const x = numProp(body, 'Left') ?? 18;
    const y = numProp(body, 'Top') ?? 24;
    const w = numProp(body, 'Width') ?? 108;
    const h = numProp(body, 'Height') ?? 26;
    const bg = sanitizeHexColor(strProp(body, 'BackColor') || undefined, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON);
    const fg = sanitizeHexColor(strProp(body, 'ForeColor') || undefined, VS6_THEME_CONSTANTS.INK_PRIMARY);
    const handler = strProp(body, 'OnClick') || `${name}_Click`;
    const delta = numProp(body, 'Delta');

    const ctrl: VsFormControl = {
      id,
      name,
      kind,
      caption: ctrlCap,
      x,
      y,
      width: w,
      height: h,
      bgColor: bg,
      fgColor: fg,
      hrHandlerName: handler,
    };
    if (delta !== null) ctrl.deltaValue = delta;
    controls.push(ctrl);
  }

  base.controls = controls;
  base.selectedControlId = controls[0]?.id || 'Form1';
  base.removedControlIds = [];
  return base;
}

/**
 * Generates clean Cobalt HTML markup from a structured `VsFormModel` for live execution/packaging.
 */
export function renderHtmlFromFormModel(form: VsFormModel): string {
  const formBg = sanitizeHexColor(form.bgColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT);
  let maxRight = 0;
  let maxBottom = 0;
  for (const ctrl of form.controls) {
    if (ctrl.kind === VsControlKind.Timer) continue;
    maxRight = Math.max(maxRight, (Number(ctrl.x) || 0) + (Number(ctrl.width) || 0));
    maxBottom = Math.max(maxBottom, (Number(ctrl.y) || 0) + (Number(ctrl.height) || 0));
  }
  const w = Math.max(240, form.canvasWidth || 340, maxRight + 16);
  const h = Math.max(160, form.canvasHeight || 204, maxBottom + 16);

  const controlEls = form.controls
    .map(ctrl => {
      const idAttr = escapeHtmlFast(ctrl.id);
      const cap = escapeHtmlFast(ctrl.caption);
      const bg = sanitizeHexColor(ctrl.bgColor, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON);
      const fg = sanitizeHexColor(ctrl.fgColor, VS6_THEME_CONSTANTS.INK_PRIMARY);
      const zCss = ctrl.kind === VsControlKind.Frame ? 'z-index:0;pointer-events:none;' : 'z-index:1;';
      const pos = `position:absolute;left:${ctrl.x}px;top:${ctrl.y}px;width:${ctrl.width}px;height:${ctrl.height}px;box-sizing:border-box;${zCss}`;
      if (ctrl.kind === VsControlKind.Label) {
        const align = ctrl.id === 'lbl-title' ? 'center' : 'flex-start';
        const bgCss = bg !== formBg ? `background-color:${bg};padding:0 4px;` : 'padding:0 2px;';
        return `      <div id="${idAttr}" style="${pos}${bgCss}color:${fg};font-size:12px;font-weight:bold;display:flex;align-items:center;justify-content:${align};letter-spacing:0.2px;overflow:hidden;white-space:nowrap;">${cap}</div>`;
      }
      if (ctrl.kind === VsControlKind.CounterDisplay) {
        const cFontPx = Math.max(13, Math.min(32, Math.floor((Number(ctrl.height) || 32) * 0.54)));
        return `      <div id="${idAttr}" style="${pos}background-color:${bg};color:${fg};border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;font-size:${cFontPx}px;line-height:1;overflow:hidden;font-weight:bold;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;display:flex;align-items:center;justify-content:center;">${cap}</div>`;
      }
      if (ctrl.kind === VsControlKind.TextBox) {
        return `      <input id="${idAttr}" type="text" value="${cap}" style="${pos}background-color:${bg};color:${fg};border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;padding:2px 6px;font-size:11px;cursor:text;" />`;
      }
      if (ctrl.kind === VsControlKind.CheckBox) {
        return `      <label style="${pos}color:${fg};font-size:11px;display:flex;align-items:center;gap:4px;cursor:pointer;"><input id="${idAttr}" type="checkbox" checked /><span>${cap}</span></label>`;
      }
      if (ctrl.kind === VsControlKind.OptionButton) {
        return `      <label style="${pos}color:${fg};font-size:11px;display:flex;align-items:center;gap:4px;cursor:pointer;"><input id="${idAttr}" type="radio" name="vs6-opt-group" /><span>${cap}</span></label>`;
      }
      if (ctrl.kind === VsControlKind.ComboBox) {
        const opts = parseListOptions(ctrl.caption)
          .map(o => `<option value="${escapeHtmlFast(o)}">${escapeHtmlFast(o)}</option>`)
          .join('');
        return `      <select id="${idAttr}" style="${pos}background-color:${bg};color:${fg};border:1px solid #7f9db9;padding:1px 4px;font-size:11px;">${opts}</select>`;
      }
      if (ctrl.kind === VsControlKind.ListBox) {
        const opts = parseListOptions(ctrl.caption)
          .map(o => `<option value="${escapeHtmlFast(o)}">${escapeHtmlFast(o)}</option>`)
          .join('');
        return `      <select id="${idAttr}" size="4" style="${pos}background-color:${bg};color:${fg};border:1px solid #7f9db9;padding:2px;font-size:11px;">${opts}</select>`;
      }
      if (ctrl.kind === VsControlKind.Frame) {
        return `      <fieldset id="${idAttr}" style="${pos}margin:0;padding:6px;border:1px solid #aca899;background-color:transparent;"><legend style="font-size:10px;color:${fg};font-weight:bold;padding:0 4px;">${cap}</legend></fieldset>`;
      }
      if (ctrl.kind === VsControlKind.PictureBox) {
        return `      <div id="${idAttr}" style="${pos}background-color:${bg};color:${fg};border:1px solid #7f9db9;display:flex;align-items:center;justify-content:center;font-size:11px;cursor:pointer;">${cap}</div>`;
      }
      if (ctrl.kind === VsControlKind.ProgressBar) {
        const pct = parseProgressPercent(ctrl.caption);
        return `      <div id="${idAttr}" data-hr-kind="progress" style="${pos}background-color:${bg};border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;overflow:hidden;position:absolute;"><div class="vs6-progress-fill" style="width:${pct}%;height:100%;background-color:${fg};"></div><span class="vs6-progress-label" style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:bold;color:#0f172a;text-shadow:0 0 2px #ffffff;">${cap}</span></div>`;
      }
      if (ctrl.kind === VsControlKind.Timer) {
        const ms = parseTimerIntervalMs(ctrl.caption);
        return `      <div id="${idAttr}" data-hr-kind="timer" data-interval="${ms}" style="display:none;"></div>`;
      }
      return `      <button id="${idAttr}" type="button" style="${pos}background-color:${bg};color:${fg};border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;font-size:11px;font-weight:bold;cursor:pointer;display:flex;align-items:center;justify-content:center;">${cap}</button>`;
    })
    .filter(Boolean)
    .join('\n');

  return [
    `<div class="vs6-runtime-form" style="width:100%;height:100%;background-color:${formBg};font-family:'DejaVu Sans',sans-serif;display:flex;flex-direction:column;box-sizing:border-box;overflow:hidden;">`,
    `  <div style="flex:1;display:flex;align-items:center;justify-content:center;overflow:auto;padding:8px;box-sizing:border-box;">`,
    `    <div style="position:relative;width:${w}px;height:${h}px;flex-shrink:0;background-color:${formBg};box-sizing:border-box;">`,
    controlEls,
    `    </div>`,
    `  </div>`,
    `  <div id="hr-app-output" style="flex:0 0 22px;height:22px;background-color:#e4e0d8;border-top:1px solid #aca899;padding:0 10px;font-size:10px;font-family:DejaVu Sans,sans-serif;color:#334155;display:flex;align-items:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;box-sizing:border-box;"></div>`,
    `</div>`,
  ].join('\n');
}

/**
 * Returns `true` when `filePath` points to a `.frm` UI form definition file.
 */
export function isUiFormFilePath(filePath: string): boolean {
  return String(filePath || '').trim().toLowerCase().endsWith('.frm');
}

/**
 * Resolves the companion `.frm` path declared by `(hrFilePath, hrSource)`, or `null`
 * if the file is a standalone HR-Lang script or an inline-`ui` app without a `.frm` link.
 */
export function resolveActiveFormPath(hrFilePath: string, hrSource: string): string | null {
  if (isUiFormFilePath(hrFilePath)) return hrFilePath;
  const formRefMatch = (hrSource || '').match(/\bform\s*:\s*"([^"]+)"/);
  if (!formRefMatch) return null;
  const ref = formRefMatch[1].trim();
  if (!ref) return null;
  if (ref.startsWith('/')) return ref;
  const dirPrefix = hrFilePath.includes('/')
    ? hrFilePath.slice(0, hrFilePath.lastIndexOf('/')) || '/mnt/exfat'
    : '/mnt/exfat';
  return `${dirPrefix}/${ref}`;
}

/**
 * Default Visual Form Definition (`C:\Form1.frm`) initialized right after `createDefaultVsFormModel`.
 */
export const DEFAULT_FORM1_FRM: string = serializeFormModelToFrm(
  createDefaultVsFormModel(),
  'Form1'
);

if (typeof VFS_INSTANCE !== 'undefined' && VFS_INSTANCE && typeof VFS_INSTANCE.writeFile === 'function') {
  VFS_INSTANCE.writeFile('/mnt/exfat/Form1.frm', DEFAULT_FORM1_FRM);
  VFS_INSTANCE.writeFile('/tmp/Form1.frm', DEFAULT_FORM1_FRM);
  VFS_INSTANCE.writeFile('/mnt/usb/Form1.frm', DEFAULT_FORM1_FRM);
}

/**
 * Determines whether opening `(filePath, content)` should default to the Visual Form Designer.
 * Inline-UI custom apps and standalone HR-Lang scripts open directly in Code view.
 */
export function shouldDefaultToFormDesigner(filePath: string, content: string): boolean {
  const lower = String(filePath || '').trim().toLowerCase();
  if (lower.endsWith('.frm') || lower.endsWith('.hrapp')) return true;
  if (lower.endsWith('.hr')) {
    return /\bapp\s+[A-Za-z0-9_-]+\s*\{/.test(content || '') && /\bform\s*:\s*"[^"]+"/.test(content || '');
  }
  return false;
}

/**
 * Loads the companion `.frm` form model for an `.hr` app file if it declares `form: "..."`.
 */
export function loadCompanionFormModel(
  filePath: string,
  content: string,
  readFile: (path: string) => unknown
): VsFormModel | null {
  const formRefMatch = (content || '').match(/\bform\s*:\s*"([^"]+)"/);
  if (!formRefMatch) return null;
  const ref = formRefMatch[1].trim();
  if (!ref) return null;
  const dirPrefix = filePath.includes('/')
    ? filePath.slice(0, filePath.lastIndexOf('/')) || '/mnt/exfat'
    : '/mnt/exfat';
  const candidates = ref.startsWith('/')
    ? [ref]
    : [`${dirPrefix}/${ref}`, `/mnt/exfat/${ref}`, `/tmp/${ref}`];
  for (const path of candidates) {
    const raw = readFile(path);
    if (typeof raw === 'string') {
      const parsed = parseFrmToFormModel(raw);
      if (parsed) return parsed;
    }
  }
  return null;
}

function sanitizeProjectSlug(raw: string, fallback: string): string {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/\.(?:hr|frm|hrapp)$/i, '')
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^[^a-z]+/, '')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32);
  return cleaned || fallback;
}

function formatDisplayTitle(rawName: string, slug: string): string {
  const trimmed = String(rawName || '').replace(/["\\\r\n]/g, '').trim();
  if (trimmed && (trimmed.includes(' ') || /[A-Z]/.test(trimmed) || !/^[a-z0-9_-]+$/.test(trimmed))) {
    return trimmed;
  }
  const source = trimmed || slug;
  return source
    .split(/[_-]+/)
    .filter(Boolean)
    .map(w => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

export function pickDeterministicProjectSlug(
  kind: HrNewProjectKind,
  readFile: (path: string) => unknown,
  preferredName?: string
): string {
  const basePrefix = kind === HrNewProjectKind.BlankScript ? 'my_script' : 'my_app';
  const base = sanitizeProjectSlug(preferredName || '', basePrefix);
  const hasCollision = (slug: string): boolean =>
    readFile(`/mnt/exfat/${slug}.hr`) !== null && readFile(`/mnt/exfat/${slug}.hr`) !== undefined;
  if (!hasCollision(base)) return base;
  for (let i = 2; i < 1000; i++) {
    const cand = `${base}_${i}`;
    if (!hasCollision(cand)) return cand;
  }
  return `${base}_new`;
}

/**
 * Generates a clean, zero-boilerplate new HR-Lang project scaffold (Blank Form, Plain Script, or Custom Web+HR App).
 */
export function createNewHrProjectScaffold(
  ideBrand: string,
  opts: NewHrProjectOptions = {}
): NewHrProjectScaffold {
  const kind = opts.kind ?? HrNewProjectKind.BlankForm;
  const readFn =
    opts.readFile ??
    ((p: string) => (typeof VFS_INSTANCE !== 'undefined' ? VFS_INSTANCE.readFile(p) : null));
  const appId = pickDeterministicProjectSlug(kind, readFn, opts.projectName);
  const title = formatDisplayTitle(opts.projectName || '', appId);
  const hrPath = `/mnt/exfat/${appId}.hr`;

  if (kind === HrNewProjectKind.BlankScript) {
    const hrContent = [
      `~//~ ${title} (${hrPath})`,
      '~//~ Press F5 (Run) to compile to WebAssembly and execute.',
      '',
      'cook main || ~> d-_-b {uwu}',
      `  ngl {{Hello from ${title}!}} >_<`,
      '  cooked 0 >_<',
      '{owo}',
      '',
    ].join('\n');
    return { kind, appId, title, hrPath, frmPath: null, frmContent: null, hrContent };
  }

  if (kind === HrNewProjectKind.CustomWebApp) {
    const hrContent = [
      `~//~ ${title} (${hrPath})`,
      '',
      `app ${appId} {`,
      `  name: "${title}",`,
      `  subtitle: "Custom Web + HR App",`,
      '  category: "Applications",',
      '  icon_bg: "#0054e3",',
      '  width: 460,',
      '  height: 320,',
      '',
      '  ui: `',
      '    <div class="app-root">',
      `      <h3 class="app-title">${escapeHtmlFast(title)}</h3>`,
      '      <div class="app-row">',
      '        <button id="run-btn" type="button">Run HR-Lang</button>',
      '        <span id="result-val">0</span>',
      '      </div>',
      '      <div id="hr-app-output">Ready.</div>',
      '    </div>',
      '  `,',
      '',
      '  style: `',
      '    .app-root { padding: 14px; font-family: DejaVu Sans, sans-serif; height: 100%; box-sizing: border-box; }',
      '    .app-title { margin: 0 0 10px 0; font-size: 14px; color: #003c74; }',
      '    .app-row { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }',
      '    #run-btn { padding: 4px 12px; font-size: 11px; font-weight: bold; cursor: pointer; }',
      '    #result-val { font-family: monospace; font-size: 14px; font-weight: bold; color: #0054e3; }',
      '    #hr-app-output { font-family: monospace; font-size: 11px; color: #334155; }',
      '  `,',
      '',
      '  script: `',
      '    let clicks = 0;',
      "    document.getElementById('run-btn')?.addEventListener('click', async () => {",
      '      clicks++;',
      "      const res = await window.hrOs.ipc.invokeHrCall('on_run', clicks);",
      "      const out = document.getElementById('hr-app-output');",
      "      if (out) out.textContent = res.stdout || ('on_run() -> ' + res.returnValue);",
      '    });',
      '  `',
      '}',
      '',
      'cook on_run |d-_-b n| ~> d-_-b {uwu}',
      '  ui_set_text {{result-val}} / n // >_<',
      `  ngl {{${title} clicked!}} >_<`,
      '  cooked n >_<',
      '{owo}',
      '',
    ].join('\n');
    return { kind, appId, title, hrPath, frmPath: null, frmContent: null, hrContent };
  }

  const frmFile = `${appId}.frm`;
  const frmPath = `/mnt/exfat/${frmFile}`;
  const blankForm = createBlankVsFormModel(appId, title, `Built in ${ideBrand}`);
  const frmContent = serializeFormModelToFrm(blankForm, 'Form1');
  const hrContent = [
    `~//~ ${title} (${hrPath})`,
    `~//~ Form: ${frmFile} — drag controls or dbl-click to wire code.`,
    '',
    `app ${appId} {`,
    `  name: "${title}",`,
    `  subtitle: "Built in ${ideBrand}",`,
    '  category: "Applications",',
    '  icon_bg: "#0054e3",',
    `  form: "${frmFile}",`,
    `  width: ${blankForm.width},`,
    `  height: ${blankForm.height}`,
    '}',
    '',
  ].join('\n');
  return { kind, appId, title, hrPath, frmPath, frmContent, hrContent };
}

/**
 * Resolves a `form: "<name>.frm"` field into `{ uiHtml, clientScript, formPath, controlCount, formModel }`.
 * Generates a clean, generic HR-Lang WASM event bridge with zero hardcoded counter boilerplate.
 */
export function compileCompanionFormUi(
  formRef: string,
  cleanAppId: string,
  readFile: (path: string) => unknown
): { uiHtml: string; clientScript: string; formPath: string; controlCount: number; formModel: VsFormModel } | null {
  if (!formRef) return null;
  const trimmedRef = formRef.trim();
  const candidates = trimmedRef.startsWith('/')
    ? [trimmedRef]
    : [`/mnt/exfat/${trimmedRef}`, `/tmp/${trimmedRef}`];
  for (const frmPath of candidates) {
    const rawFrm = readFile(frmPath);
    if (typeof rawFrm !== 'string') continue;
    const parsed = parseFrmToFormModel(rawFrm);
    if (!parsed) continue;
    const uiHtml = renderHtmlFromFormModel(parsed);
    const bindings = parsed.controls
      .map(c => {
        const qId = JSON.stringify(c.id);
        const qHandler = JSON.stringify(c.hrHandlerName || `${c.name}_Click`);
        const qCaption = JSON.stringify(c.caption || c.name);
        if (c.kind === VsControlKind.Timer) {
          const ms = parseTimerIntervalMs(c.caption);
          return (
            `{ let __t = 0; setInterval(() => { __t++; __hrDispatch(${qHandler}, __t, ${qCaption}, ${qId}, true); }, ${ms}); }`
          );
        }
        if (c.kind === VsControlKind.CheckBox || c.kind === VsControlKind.OptionButton) {
          return (
            `document.getElementById(${qId})?.addEventListener('change', (ev) => { ` +
            `const el = ev.currentTarget; __hrDispatch(${qHandler}, el && el.checked ? 1 : 0, ${qCaption}, ${qId}); });`
          );
        }
        if (c.kind === VsControlKind.TextBox) {
          return (
            `{ const __tb = document.getElementById(${qId}); const __runTb = () => { ` +
            `const raw = __tb ? String(__tb.value || '') : ''; const n = parseInt(raw, 10); ` +
            `__hrDispatch(${qHandler}, Number.isNaN(n) ? raw.length : n, ${qCaption}, ${qId}); }; ` +
            `__tb?.addEventListener('change', __runTb); __tb?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') __runTb(); }); }`
          );
        }
        if (c.kind === VsControlKind.ComboBox || c.kind === VsControlKind.ListBox) {
          return (
            `document.getElementById(${qId})?.addEventListener('change', (ev) => { ` +
            `const el = ev.currentTarget; __hrDispatch(${qHandler}, el ? (el.selectedIndex | 0) : 0, ${qCaption}, ${qId}); });`
          );
        }
        if (
          c.kind === VsControlKind.CommandButton ||
          c.kind === VsControlKind.PictureBox ||
          c.kind === VsControlKind.Label
        ) {
          return (
            `{ let __clicks = 0; document.getElementById(${qId})?.addEventListener('click', () => { ` +
            `__clicks++; __hrDispatch(${qHandler}, __clicks, ${qCaption}, ${qId}); }); }`
          );
        }
        return '';
      })
      .filter(Boolean)
      .join('\n    ');

    const qAppId = JSON.stringify(`app-${cleanAppId}`);
    const clientScript = [
      `const __hrDispatch = (fnName, argVal, label, senderId, quietMissing) => {`,
      `      const outEl = document.getElementById('hr-app-output');`,
      `      if (window.HR_DEBUG_ENGINE && window.HR_DEBUG_ENGINE.getBreakpoints().length > 0) {`,
      `        window.HR_DEBUG_ENGINE.interceptOrExecuteEvent(${qAppId}, fnName, senderId, argVal, 0, window.__vs6_active_source || '', (v, m) => {`,
      `          if (outEl) outEl.textContent = m || (fnName + '() -> ' + String(v));`,
      `        });`,
      `        return;`,
      `      }`,
      `      if (window.hrOs && window.hrOs.ipc && typeof window.hrOs.ipc.invokeHrCall === 'function') {`,
      `        window.hrOs.ipc.invokeHrCall(fnName, argVal).then(res => {`,
      `          if (!outEl) return;`,
      `          if (res && res.found) {`,
      `            outEl.textContent = res.stdout ? res.stdout : (fnName + '() -> ' + String(res.returnValue));`,
      `          } else if (!quietMissing) {`,
      `            outEl.textContent = label + ' (add cook ' + fnName + ' in Code)';`,
      `          }`,
      `        }).catch(err => {`,
      `          if (outEl && !quietMissing) outEl.textContent = '[HR ERR] ' + String(err);`,
      `        });`,
      `      }`,
      `    };`,
      `    ${bindings}`,
      `    __hrDispatch('Form1_Load', 0, 'Form1', 'Form1', true);`,
    ].join('\n    ');
    return {
      uiHtml,
      clientScript,
      formPath: frmPath,
      controlCount: parsed.controls.length,
      formModel: parsed,
    };
  }
  return null;
}

export enum FormAlignOp {
  AlignLeft = 'left',
  CenterH = 'center_h',
  AlignTop = 'top',
  DistributeH = 'dist_h',
  DistributeV = 'dist_v',
  SameWidth = 'same_w',
}

type DesignerResizeDir = 'nw' | 'n' | 'ne' | 'e' | 'se' | 's' | 'sw' | 'w';

export const CTRL_RESIZE_HANDLES: ReadonlyArray<{
  readonly dir: DesignerResizeDir;
  readonly cursor: string;
  readonly posCss: string;
}> = [
  { dir: 'nw', cursor: 'nwse-resize', posCss: 'top:-4px;left:-4px;' },
  { dir: 'n', cursor: 'ns-resize', posCss: 'top:-4px;left:calc(50% - 3px);' },
  { dir: 'ne', cursor: 'nesw-resize', posCss: 'top:-4px;right:-4px;' },
  { dir: 'e', cursor: 'ew-resize', posCss: 'top:calc(50% - 3px);right:-4px;' },
  { dir: 'se', cursor: 'nwse-resize', posCss: 'bottom:-4px;right:-4px;' },
  { dir: 's', cursor: 'ns-resize', posCss: 'bottom:-4px;left:calc(50% - 3px);' },
  { dir: 'sw', cursor: 'nesw-resize', posCss: 'bottom:-4px;left:-4px;' },
  { dir: 'w', cursor: 'ew-resize', posCss: 'top:calc(50% - 3px);left:-4px;' },
];

export function resolveDesignerControlBorderCss(
  kind: VsControlKind,
  isSelected: boolean,
  isPrimary: boolean = true
): string {
  if (isSelected) {
    return isPrimary
      ? `border:2px dashed ${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};`
      : 'border:2px dashed #0284c7;';
  }
  if (kind === VsControlKind.CommandButton) {
    return `border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};border-bottom:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};`;
  }
  if (
    kind === VsControlKind.CounterDisplay ||
    kind === VsControlKind.TextBox ||
    kind === VsControlKind.ComboBox ||
    kind === VsControlKind.ListBox ||
    kind === VsControlKind.PictureBox ||
    kind === VsControlKind.ProgressBar
  ) {
    return `border-top:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};border-left:1px solid ${VS6_THEME_CONSTANTS.BORDER_CONTROL};border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;`;
  }
  if (kind === VsControlKind.Frame) {
    return `border:1px solid ${VS6_THEME_CONSTANTS.BORDER_TAB_IDLE};`;
  }
  return 'border:1px solid transparent;';
}

export function renderDesignerControlHandlesHtml(ctrl: VsFormControl): string {
  const safeId = escapeHtmlFast(ctrl.id);
  const safeName = escapeHtmlFast(ctrl.name);
  return CTRL_RESIZE_HANDLES.map(h => {
    const extraCls = h.dir === 'se' ? ' vs6-ctrl-resize-se' : '';
    const bg = h.dir === 'se' ? '#facc15' : VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE;
    const border = h.dir === 'se' ? '#000000' : '#ffffff';
    return (
      `<span class="vs6-ctrl-resize-handle${extraCls}" data-ctrl-id="${safeId}" data-ctrl-dir="${h.dir}" ` +
      `title="Drag to resize ${safeName} (${h.dir.toUpperCase()})" ` +
      `style="position:absolute;${h.posCss}width:7px;height:7px;background-color:${bg};border:1px solid ${border};cursor:${h.cursor};z-index:12;box-sizing:border-box;touch-action:none;"></span>`
    );
  }).join('');
}

/** Applies one-click alignment/distribution across 2+ selected Form controls. */
export function applyMultiControlAlignment(form: VsFormModel, op: FormAlignOp): boolean {
  const ids = getSelectedControlIds(form);
  if (ids.length < 2) return false;
  const ctrls = ids
    .map(id => form.controls.find(c => c.id === id))
    .filter((c): c is VsFormControl => Boolean(c));
  if (ctrls.length < 2) return false;
  const primary = form.controls.find(c => c.id === form.selectedControlId) || ctrls[0];

  if (op === FormAlignOp.AlignLeft) {
    const minX = Math.min(...ctrls.map(c => c.x));
    ctrls.forEach(c => { c.x = minX; });
  } else if (op === FormAlignOp.CenterH) {
    const targetCx = primary.x + Math.round(primary.width / 2);
    ctrls.forEach(c => { c.x = Math.max(0, targetCx - Math.round(c.width / 2)); });
  } else if (op === FormAlignOp.AlignTop) {
    const minY = Math.min(...ctrls.map(c => c.y));
    ctrls.forEach(c => { c.y = minY; });
  } else if (op === FormAlignOp.SameWidth) {
    ctrls.forEach(c => { c.width = primary.width; });
  } else if (op === FormAlignOp.DistributeH && ctrls.length >= 2) {
    const sorted = [...ctrls].sort((a, b) => a.x - b.x);
    const first = sorted[0];
    const last = sorted[sorted.length - 1];
    const totalCtrlW = sorted.reduce((sum, c) => sum + c.width, 0);
    const span = Math.max(totalCtrlW + (sorted.length - 1) * 4, last.x + last.width - first.x);
    const gap = Math.round((span - totalCtrlW) / (sorted.length - 1));
    let curX = first.x;
    for (const c of sorted) {
      c.x = curX;
      curX += c.width + Math.max(4, gap);
    }
  } else if (op === FormAlignOp.DistributeV && ctrls.length >= 2) {
    const sorted = [...ctrls].sort((a, b) => a.y - b.y);
    const first = sorted[0];
    const last = sorted[sorted.length - 1];
    const totalCtrlH = sorted.reduce((sum, c) => sum + c.height, 0);
    const span = Math.max(totalCtrlH + (sorted.length - 1) * 4, last.y + last.height - first.y);
    const gap = Math.round((span - totalCtrlH) / (sorted.length - 1));
    let curY = first.y;
    for (const c of sorted) {
      c.y = curY;
      curY += c.height + Math.max(4, gap);
    }
  }
  return true;
}

/**
 * Renders the HR-Code 6.0 Form Designer MDI child window (`Form1 (Form)`)
 * with multi-selection borders, wired-handler indicator dots, and marquee selection box.
 */
export function renderVs6FormDesignerHtml(form: VsFormModel, sourceCode: string = ''): string {
  const cw = form.canvasWidth || 320;
  const ch = form.canvasHeight || 208;
  const safeFormBg = sanitizeHexColor(form.bgColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT);
  const selIds = getSelectedControlIds(form);
  const selSet = new Set(selIds);
  const isFormSel = selIds.length === 0 || form.selectedControlId === 'Form1';
  const gridBgCss =
    typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser()
      ? 'background-image:radial-gradient(rgba(71,85,105,0.28) 1px, transparent 1px);background-size:8px 8px;'
      : '';

  const controlsHtml = form.controls
    .map(ctrl => {
      const isSel = selSet.has(ctrl.id);
      const isPrimary = isSel && ctrl.id === form.selectedControlId;
      const borderCss = resolveDesignerControlBorderCss(ctrl.kind, isSel, isPrimary);
      const safeCap = escapeHtmlFast(ctrl.caption);
      const safeName = escapeHtmlFast(ctrl.name);
      const safeCtrlBg = sanitizeHexColor(ctrl.bgColor, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON);
      const safeCtrlFg = sanitizeHexColor(ctrl.fgColor, VS6_THEME_CONSTANTS.INK_PRIMARY);
      const handleDots = isSel && selIds.length === 1 ? renderDesignerControlHandlesHtml(ctrl) : '';
      const wiredLine = sourceCode ? findHrHandlerLine(sourceCode, ctrl.hrHandlerName) : null;
      const wiredDot =
        wiredLine !== null
          ? `<span class="vs6-wired-dot" title="Wired to ${escapeHtmlFast(ctrl.hrHandlerName)}() on Line ${wiredLine}" style="position:absolute;top:3px;right:6px;width:5px;height:5px;border-radius:50%;background-color:#16a34a;border:1px solid #ffffff;pointer-events:none;z-index:6;"></span>`
          : '';
      let ctrlInner = `<span>${safeCap}</span>`;
      let align = ctrl.kind === VsControlKind.Label ? 'flex-start' : 'center';
      const fontSz =
        ctrl.kind === VsControlKind.CounterDisplay
          ? `${Math.max(13, Math.min(28, Math.floor((Number(ctrl.height) || 32) * 0.54)))}px`
          : ctrl.kind === VsControlKind.Label
          ? '11.5px'
          : '10.5px';
      const extraFontCss =
        ctrl.kind === VsControlKind.CounterDisplay
          ? 'font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;'
          : '';
      if (ctrl.kind === VsControlKind.CheckBox) {
        ctrlInner = `<span style="display:inline-flex;align-items:center;gap:4px;"><span style="width:11px;height:11px;background:#ffffff;border:1px solid #7f9db9;display:inline-flex;align-items:center;justify-content:center;font-size:9px;color:#16a34a;font-weight:bold;">&#10003;</span><span>${safeCap}</span></span>`;
        align = 'flex-start';
      } else if (ctrl.kind === VsControlKind.OptionButton) {
        ctrlInner = `<span style="display:inline-flex;align-items:center;gap:4px;"><span style="width:11px;height:11px;border-radius:50%;background:#ffffff;border:1px solid #7f9db9;display:inline-flex;align-items:center;justify-content:center;"><span style="width:5px;height:5px;border-radius:50%;background:#0054e3;display:block;"></span></span><span>${safeCap}</span></span>`;
        align = 'flex-start';
      } else if (ctrl.kind === VsControlKind.ComboBox) {
        const firstOpt = String(ctrl.caption || 'Option 1').split(',')[0].trim() || ctrl.caption;
        ctrlInner = `<span style="display:inline-flex;width:100%;justify-content:space-between;align-items:center;padding:0 2px;gap:3px;min-width:0;"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0;text-align:left;">${escapeHtmlFast(firstOpt)}</span><span style="font-size:8px;flex-shrink:0;">&#9660;</span></span>`;
      } else if (ctrl.kind === VsControlKind.ListBox) {
        const items = parseListOptions(ctrl.caption);
        const listRows = items
          .slice(0, 4)
          .map((it, idx) =>
            idx === 0
              ? `<div style="background:#316ac5;color:#ffffff;padding:0 2px;overflow:hidden;white-space:nowrap;">${escapeHtmlFast(it)}</div>`
              : `<div style="padding:0 2px;overflow:hidden;white-space:nowrap;">${escapeHtmlFast(it)}</div>`
          )
          .join('');
        ctrlInner = `<div style="display:flex;flex-direction:column;width:100%;font-size:9px;color:${safeCtrlFg};">${listRows}</div>`;
        align = 'flex-start';
      } else if (ctrl.kind === VsControlKind.Frame) {
        ctrlInner = `<span style="position:absolute;top:-7px;left:8px;background:${safeFormBg};padding:0 4px;font-size:9.5px;color:${safeCtrlFg};">${safeCap}</span>`;
        align = 'flex-start';
      } else if (ctrl.kind === VsControlKind.PictureBox) {
        ctrlInner = `<span style="display:inline-flex;align-items:center;gap:4px;"><span style="font-size:10px;">${VS6_SVG_ICONS.toolPicture}</span><span style="font-size:9.5px;">${safeCap}</span></span>`;
      } else if (ctrl.kind === VsControlKind.Timer) {
        ctrlInner = `<span style="display:inline-flex;align-items:center;gap:4px;"><span style="font-size:10px;">${VS6_SVG_ICONS.toolTimer}</span><span style="font-size:9px;">${safeName} (${safeCap}ms)</span></span>`;
      } else if (ctrl.kind === VsControlKind.ProgressBar) {
        const pctVal = parseProgressPercent(ctrl.caption);
        ctrlInner = `<div style="position:relative;width:100%;height:100%;display:flex;align-items:center;"><div style="position:absolute;left:0;top:1px;bottom:1px;width:${pctVal}%;background-color:${safeCtrlFg};"></div><span style="position:relative;width:100%;text-align:center;font-size:9px;color:#0f172a;text-shadow:0 0 2px #ffffff;">${safeCap}</span></div>`;
      }
      const zIdx = ctrl.kind === VsControlKind.Frame ? 0 : isSel ? 5 : 2;
      const bgCss = ctrl.kind === VsControlKind.Frame ? 'background-color:transparent;' : `background-color:${safeCtrlBg};`;
      const selAttr = isSel ? ' data-selected="1"' : '';
      const tip =
        `${safeName} (${ctrl.id}): Drag to move • Shift+Click/Marquee: multi-select • Dbl-click: ` +
        (wiredLine !== null ? `${ctrl.hrHandlerName}() Ln ${wiredLine}` : `wire ${ctrl.hrHandlerName}()`);
      return (
        `<div class="vs6-form-ctrl" data-ctrl-id="${escapeHtmlFast(ctrl.id)}"${selAttr} title="${escapeHtmlFast(tip)}" ` +
        `style="position:absolute;left:${Number(ctrl.x) || 0}px;top:${Number(ctrl.y) || 0}px;width:${Number(ctrl.width) || 40}px;height:${Number(ctrl.height) || 20}px;${bgCss}color:${safeCtrlFg};${borderCss}z-index:${zIdx};display:flex;align-items:center;justify-content:${align};font-size:${fontSz};${extraFontCss}font-weight:bold;cursor:move;user-select:none;touch-action:none;box-sizing:border-box;padding:0 4px;">` +
        `${handleDots}${wiredDot}${ctrlInner}` +
        `</div>`
      );
    })
    .join('');

  const headerHint = selIds.length > 1 ? `${selIds.length} selected` : 'Dbl-click: Code';
  return (
    `<div style="width:100%;height:100%;background-color:${VS6_THEME_CONSTANTS.BG_MDI_WORKSPACE};padding:6px;box-sizing:border-box;display:flex;flex-direction:column;align-items:center;justify-content:center;overflow:auto;">` +
    `<div id="vs6-form-window" style="position:relative;width:${cw}px;height:${ch}px;background-color:${VS6_THEME_CONSTANTS.BG_FORM_DEFAULT};border-top:2px solid #ffffff;border-left:2px solid #ffffff;border-right:2px solid ${VS6_THEME_CONSTANTS.BORDER_DARKER};border-bottom:2px solid ${VS6_THEME_CONSTANTS.BORDER_DARKER};${isFormSel ? `outline:2px dashed ${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};` : ''}display:flex;flex-direction:column;box-sizing:border-box;margin:0 auto;flex-shrink:0;">` +
    `<div id="vs6-form-header" style="height:18px;flex:0 0 18px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};color:#ffffff;display:flex;align-items:center;justify-content:space-between;gap:6px;padding:0 6px;font-size:10px;font-weight:bold;cursor:default;user-select:none;overflow:hidden;white-space:nowrap;">` +
    `<span id="vs6-form-header-title" style="display:flex;align-items:center;gap:4px;min-width:0;overflow:hidden;white-space:nowrap;">${VS6_SVG_ICONS.viewForm}<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${VS6_THEME_CONSTANTS.FORM_NAME} (${escapeHtmlFast(form.title)} &#8212; ${form.width}x${form.height})</span></span>` +
    `<span id="vs6-form-header-hint" style="font-size:9px;color:#dbeafe;flex-shrink:0;">${headerHint}</span>` +
    `</div>` +
    `<div id="vs6-form-canvas" style="position:relative;flex:1;background-color:${safeFormBg};${gridBgCss}overflow:hidden;">` +
    (form.controls.length === 0
      ? `<div style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;pointer-events:none;color:#64748b;font-size:10px;text-align:center;padding:14px;">Blank Form &#8212; click or drag controls from the Toolbox on the left.</div>`
      : '') +
    `${controlsHtml}` +
    `<div id="vs6-marquee-box" style="display:none;position:absolute;border:1px dashed #0054e3;background-color:rgba(0,84,227,0.12);pointer-events:none;z-index:22;box-sizing:border-box;"></div>` +
    `<div id="vs6-snap-v" style="display:none;position:absolute;top:0;bottom:0;width:1px;border-left:1px dashed #0054e3;pointer-events:none;z-index:18;"></div>` +
    `<div id="vs6-snap-h" style="display:none;position:absolute;left:0;right:0;height:1px;border-top:1px dashed #0054e3;pointer-events:none;z-index:18;"></div>` +
    `<div id="vs6-geom-hud" style="display:none;position:absolute;top:4px;right:4px;background-color:#0f172a;color:#f8fafc;font-family:DejaVu Sans Mono,monospace;font-size:9px;padding:1px 5px;pointer-events:none;z-index:20;font-variant-numeric:tabular-nums;"></div>` +
    `</div>` +
    `<div id="vs6-form-resize-e" data-form-dir="e" title="Drag to resize Form1 width" style="position:absolute;top:18px;right:-4px;bottom:8px;width:7px;cursor:ew-resize;z-index:20;touch-action:none;"></div>` +
    `<div id="vs6-form-resize-s" data-form-dir="s" title="Drag to resize Form1 height" style="position:absolute;left:8px;right:8px;bottom:-4px;height:7px;cursor:ns-resize;z-index:20;touch-action:none;"></div>` +
    `<div id="vs6-form-resize-se" data-form-dir="se" title="Drag to resize Form1 (${form.width}x${form.height})" style="position:absolute;right:-4px;bottom:-4px;width:9px;height:9px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};border:1px solid #ffffff;cursor:nwse-resize;z-index:25;touch-action:none;"></div>` +
    `</div>` +
    `</div>`
  );
}

/**
 * Renders the Properties Window for Form1, a single control (with live UI<->Code link status),
 * or a multi-control selection (with one-click alignment & bulk property editing).
 */
export function renderVs6PropertiesHtml(
  form: VsFormModel,
  sourceCode: string = '',
  isCodeView: boolean = false
): string {
  const inputStyle =
    'width:100%;border:none;background-color:#ffffff;color:#000000;font-size:9px;padding:0 3px;line-height:1.25;outline:none;box-sizing:border-box;';
  const selIds = getSelectedControlIds(form);

  if (selIds.length > 1) {
    const selCtrls = selIds
      .map(id => form.controls.find(c => c.id === id))
      .filter((c): c is VsFormControl => Boolean(c));
    const common = (getter: (c: VsFormControl) => string): string => {
      const first = getter(selCtrls[0]);
      return selCtrls.every(c => getter(c) === first) ? first : '';
    };
    const alignBtnCss =
      'flex:1 1 30%;background-color:#ece9d8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #808080;border-bottom:1px solid #808080;color:#0f172a;font-size:8.5px;font-weight:bold;padding:2px 2px;cursor:pointer;text-align:center;';
    return (
      `<div style="display:flex;flex-direction:column;font-size:9px;line-height:1.25;color:#000000;background-color:#ffffff;border:1px solid #808080;">` +
      `<div id="vs6-multi-prop-header" style="background-color:#dbeafe;color:#1e3a8a;padding:2px 4px;font-weight:bold;border-bottom:1px solid #93c5fd;">${selCtrls.length} controls selected</div>` +
      `<div style="display:flex;flex-wrap:wrap;gap:2px;padding:3px;background-color:#f8fafc;border-bottom:1px solid #cbd5e1;">` +
      `<button class="vs6-align-btn" data-align="${FormAlignOp.AlignLeft}" title="Align Left Edges" style="${alignBtnCss}">Left</button>` +
      `<button class="vs6-align-btn" data-align="${FormAlignOp.CenterH}" title="Center Horizontally" style="${alignBtnCss}">Center</button>` +
      `<button class="vs6-align-btn" data-align="${FormAlignOp.AlignTop}" title="Align Top Edges" style="${alignBtnCss}">Top</button>` +
      `<button class="vs6-align-btn" data-align="${FormAlignOp.DistributeH}" title="Distribute Horizontally" style="${alignBtnCss}">Dist H</button>` +
      `<button class="vs6-align-btn" data-align="${FormAlignOp.DistributeV}" title="Distribute Vertically" style="${alignBtnCss}">Dist V</button>` +
      `<button class="vs6-align-btn" data-align="${FormAlignOp.SameWidth}" title="Match Primary Width" style="${alignBtnCss}">=Width</button>` +
      `</div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Color</span><input class="vs6-prop-input" data-prop="bgColor" placeholder="(mixed)" value="${escapeHtmlFast(common(c => c.bgColor))}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Text</span><input class="vs6-prop-input" data-prop="fgColor" placeholder="(mixed)" value="${escapeHtmlFast(common(c => c.fgColor))}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Width</span><input class="vs6-prop-input vs6-prop-w" data-prop="width" placeholder="(mixed)" value="${escapeHtmlFast(common(c => String(c.width)))}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Height</span><input class="vs6-prop-input vs6-prop-h" data-prop="height" placeholder="(mixed)" value="${escapeHtmlFast(common(c => String(c.height)))}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;gap:2px;margin:2px;">` +
      `<button id="vs6-prop-dup-ctrl" title="Duplicate selected controls (Ctrl+D)" style="flex:1;background-color:#ece9d8;border:1px solid #7f9db9;color:#0f172a;font-size:9px;font-weight:bold;padding:1px 3px;cursor:pointer;">Dup</button>` +
      `<button id="vs6-prop-delete-ctrl" title="Remove selected controls (Del)" style="flex:1;background-color:#fee2e2;border:1px solid #dc2626;color:#991b1b;font-size:9px;font-weight:bold;padding:1px 4px;cursor:pointer;">Del (${selCtrls.length})</button>` +
      `</div>` +
      `</div>`
    );
  }

  if (form.selectedControlId === 'Form1' || form.controls.length === 0 || selIds.length === 0) {
    return (
      `<div style="display:flex;flex-direction:column;font-size:9px;line-height:1.25;color:#000000;background-color:#ffffff;border:1px solid #808080;">` +
      `<div style="background-color:#e4e0d8;padding:1px 4px;font-weight:bold;border-bottom:1px solid #aca899;">Form1 (Form)</div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:46px;background-color:#f1f5f9;padding:0 3px;border-right:1px solid #cbd5e1;">Title</span><input class="vs6-prop-input" data-prop="formTitle" value="${escapeHtmlFast(form.title)}" style="${inputStyle}" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:46px;background-color:#f1f5f9;padding:0 3px;border-right:1px solid #cbd5e1;">Color</span><input class="vs6-prop-input" data-prop="formBg" value="${escapeHtmlFast(form.bgColor)}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:46px;background-color:#f1f5f9;padding:0 3px;border-right:1px solid #cbd5e1;">Width</span><input class="vs6-prop-input" data-prop="formWidth" value="${form.width}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:46px;background-color:#f1f5f9;padding:0 3px;border-right:1px solid #cbd5e1;">Height</span><input class="vs6-prop-input" data-prop="formHeight" value="${form.height}" style="${inputStyle}font-family:monospace;" /></div>` +
      `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:46px;background-color:#f1f5f9;padding:0 3px;border-right:1px solid #cbd5e1;">Canvas</span><span class="vs6-prop-pos-val" style="flex:1;padding:0 3px;font-family:monospace;">${form.canvasWidth || 316}x${form.canvasHeight || 196}</span></div>` +
      `<button class="vs6-prop-jump-code" style="margin:2px;background-color:#ece9d8;border:1px solid #000080;color:#000080;font-size:9px;font-weight:bold;padding:1px 4px;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:3px;">${VS6_SVG_ICONS.viewCode}<span>Code-Behind</span></button>` +
      `</div>`
    );
  }
  const ctrl = form.controls.find(c => c.id === selIds[0]) || form.controls[0];
  if (!ctrl) return '';
  const wiredLine = sourceCode ? findHrHandlerLine(sourceCode, ctrl.hrHandlerName) : null;
  const linkBadge =
    wiredLine !== null
      ? `<span id="vs6-prop-link-status" style="color:#15803d;font-weight:bold;font-size:8px;white-space:nowrap;">&#9679; Ln ${wiredLine}</span>`
      : `<span id="vs6-prop-link-status" style="color:#64748b;font-size:8px;white-space:nowrap;">&#9675; Unwired</span>`;
  const codeBtnLabel = wiredLine !== null ? (isCodeView ? 'Show on Form' : 'Go to Code') : '+ Wire Code';
  const codeBtnMode = wiredLine !== null && isCodeView ? 'form' : 'code';
  return (
    `<div style="display:flex;flex-direction:column;font-size:9px;line-height:1.25;color:#000000;background-color:#ffffff;border:1px solid #808080;">` +
    `<div style="background-color:#e4e0d8;padding:1px 4px;font-weight:bold;border-bottom:1px solid #aca899;display:flex;justify-content:space-between;align-items:center;gap:3px;"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtmlFast(ctrl.name)} (${escapeHtmlFast(ctrl.kind)})">${escapeHtmlFast(ctrl.name)}</span>${linkBadge}</div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Type</span><span style="flex:1;padding:1px 3px;color:#475569;font-family:monospace;">${escapeHtmlFast(ctrl.kind)}</span></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Name</span><input class="vs6-prop-input" data-prop="name" value="${escapeHtmlFast(ctrl.name)}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">ID</span><input class="vs6-prop-input" data-prop="id" value="${escapeHtmlFast(ctrl.id)}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Caption</span><input class="vs6-prop-input" data-prop="caption" value="${escapeHtmlFast(ctrl.caption)}" style="${inputStyle}" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Color</span><input class="vs6-prop-input" data-prop="bgColor" value="${escapeHtmlFast(ctrl.bgColor)}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Text</span><input class="vs6-prop-input" data-prop="fgColor" value="${escapeHtmlFast(ctrl.fgColor)}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Width</span><input class="vs6-prop-input vs6-prop-w" data-prop="width" value="${ctrl.width}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Height</span><input class="vs6-prop-input vs6-prop-h" data-prop="height" value="${ctrl.height}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">X / Y</span><div style="display:flex;flex:1;min-width:0;"><input class="vs6-prop-input vs6-prop-x" data-prop="x" value="${ctrl.x}" style="${inputStyle}width:50%;border-right:1px solid #e2e8f0;font-family:monospace;" /><input class="vs6-prop-input vs6-prop-y" data-prop="y" value="${ctrl.y}" style="${inputStyle}width:50%;font-family:monospace;" /></div></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Handler</span><input class="vs6-prop-input" data-prop="handler" value="${escapeHtmlFast(ctrl.hrHandlerName)}" style="${inputStyle}color:#0369a1;font-weight:bold;font-size:8.5px;font-family:monospace;" /></div>` +
    `<div style="display:flex;gap:2px;margin:2px;">` +
    `<button class="vs6-prop-jump-code" data-jump-mode="${codeBtnMode}" style="flex:1;background-color:#ece9d8;border:1px solid #000080;color:#000080;font-size:9px;font-weight:bold;padding:1px 3px;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:2px;">${codeBtnMode === 'form' ? VS6_SVG_ICONS.viewForm : VS6_SVG_ICONS.viewCode}<span>${codeBtnLabel}</span></button>` +
    `<button id="vs6-prop-delete-ctrl" title="Remove selected control from Form (Del)" style="background-color:#fee2e2;border:1px solid #dc2626;color:#991b1b;font-size:9px;font-weight:bold;padding:1px 5px;cursor:pointer;">Del</button>` +
    `</div>` +
    `</div>`
  );
}
