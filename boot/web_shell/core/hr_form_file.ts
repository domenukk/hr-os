/**
 * Structured `.frm` Visual Form Definition Serializer, Parser & HTML Renderer
 * =========================================================================
 * Keeps visual form layout in a dedicated `Form1.frm` file while `.hr` files
 * stay clean HR-Lang application metadata and event handler code-behind.
 */

import {
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsFormControl,
  VsFormModel,
  createDefaultVsFormModel,
} from './hr_debugger_theme';
import { VFS_INSTANCE } from './vfs';
import { escapeHtmlFast } from './hr_syntax';

const VALID_CONTROL_KINDS = new Set<string>(Object.values(VsControlKind));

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
  const w = Math.max(280, form.canvasWidth || 344);
  const h = Math.max(190, form.canvasHeight || 204);

  const controlEls = form.controls
    .map(ctrl => {
      const idAttr = escapeHtmlFast(ctrl.id);
      const cap = escapeHtmlFast(ctrl.caption);
      const bg = sanitizeHexColor(ctrl.bgColor, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON);
      const fg = sanitizeHexColor(ctrl.fgColor, VS6_THEME_CONSTANTS.INK_PRIMARY);
      const pos = `position:absolute;left:${ctrl.x}px;top:${ctrl.y}px;width:${ctrl.width}px;height:${ctrl.height}px;box-sizing:border-box;`;
      if (ctrl.kind === VsControlKind.Label) {
        return `      <div id="${idAttr}" style="${pos}color:${fg};font-size:13px;font-weight:bold;display:flex;align-items:center;justify-content:center;letter-spacing:0.2px;">${cap}</div>`;
      }
      if (ctrl.kind === VsControlKind.CounterDisplay) {
        return `      <div id="${idAttr}" style="${pos}background-color:${bg};color:${fg};border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;font-size:36px;font-weight:bold;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;display:flex;align-items:center;justify-content:center;">${cap}</div>`;
      }
      if (ctrl.kind === VsControlKind.TextBox) {
        return `      <input id="${idAttr}" type="text" value="${cap}" style="${pos}background-color:#ffffff;color:${fg};border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;padding:2px 6px;font-size:11px;cursor:text;" />`;
      }
      if (ctrl.kind === VsControlKind.CheckBox) {
        return `      <label id="${idAttr}" style="${pos}color:${fg};font-size:11px;display:flex;align-items:center;gap:4px;cursor:pointer;"><input type="checkbox" checked /><span>${cap}</span></label>`;
      }
      if (ctrl.kind === VsControlKind.Timer) {
        return '';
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
 */
export function shouldDefaultToFormDesigner(filePath: string, content: string): boolean {
  const lower = String(filePath || '').trim().toLowerCase();
  if (lower.endsWith('.frm') || lower.endsWith('.hrapp')) return true;
  if (lower.endsWith('.hr')) {
    return /\bapp\s+[A-Za-z0-9_-]+\s*\{/.test(content || '');
  }
  return false;
}

/**
 * Loads the companion `.frm` form model for an `.hr` app file if present in `readFile`.
 */
export function loadCompanionFormModel(
  filePath: string,
  content: string,
  readFile: (path: string) => unknown
): VsFormModel | null {
  const formRefMatch = content.match(/\bform\s*:\s*"([^"]+)"/);
  const dirPrefix = filePath.includes('/')
    ? filePath.slice(0, filePath.lastIndexOf('/')) || '/mnt/exfat'
    : '/mnt/exfat';
  const candidates = formRefMatch
    ? [`${dirPrefix}/${formRefMatch[1]}`, `/mnt/exfat/${formRefMatch[1]}`, '/mnt/exfat/Form1.frm']
    : ['/mnt/exfat/Form1.frm', '/tmp/Form1.frm'];
  for (const path of candidates) {
    const raw = readFile(path);
    if (typeof raw === 'string') {
      const parsed = parseFrmToFormModel(raw);
      if (parsed) return parsed;
    }
  }
  return null;
}

/**
 * Generates a paired `.frm` UI file and clean `.hr` code-behind scaffold for New Project.
 */
export function createNewHrProjectScaffold(ideBrand: string): {
  hrPath: string;
  frmPath: string;
  frmContent: string;
  hrContent: string;
} {
  const nextId = Math.floor(100 + Math.random() * 899);
  const hrPath = `/mnt/exfat/custom_app_${nextId}.hr`;
  const frmPath = `/mnt/exfat/custom_app_${nextId}.frm`;
  const newForm = createDefaultVsFormModel();
  newForm.appId = `custom_${nextId}`;
  newForm.title = `Custom App ${nextId}`;
  newForm.subtitle = `Built in ${ideBrand}`;
  const frmContent = serializeFormModelToFrm(newForm, 'Form1');
  const hrContent = [
    `~//~ HR-OS Custom Application (${hrPath})`,
    `~//~ UI Form File: C:\\custom_app_${nextId}.frm (Visual Form Designer)`,
    '',
    `app custom_${nextId} {`,
    `  name: "Custom App ${nextId}",`,
    `  subtitle: "Built in ${ideBrand}",`,
    `  category: "Utilities",`,
    `  icon_bg: "#0054e3",`,
    `  form: "custom_app_${nextId}.frm",`,
    `  width: 460,`,
    `  height: 380`,
    '}',
    '',
    'jk state_count ~> 0 >_<',
    '',
    'cook CommandInc_Click |$_$ sender| ~> d-_-b {uwu}',
    '  jk next_val ~> state_count +_+ 1 >_<',
    '  state_count ~> next_val >_<',
    '  ui_set_text {{count-val}} / state_count // >_<',
    '  cooked state_count >_<',
    '{owo}',
  ].join('\n');
  return { hrPath, frmPath, frmContent, hrContent };
}

/**
 * Resolves a `form: "Form1.frm"` field into `{ uiHtml, clientScript, formPath, controlCount }`.
 */
export function compileCompanionFormUi(
  formRef: string,
  cleanAppId: string,
  readFile: (path: string) => unknown
): { uiHtml: string; clientScript: string; formPath: string; controlCount: number } | null {
  if (!formRef) return null;
  const candidates = [
    formRef.startsWith('/') ? formRef : `/mnt/exfat/${formRef}`,
    formRef.startsWith('/') ? formRef : `/tmp/${formRef}`,
    '/mnt/exfat/Form1.frm',
    '/tmp/Form1.frm',
  ];
  for (const frmPath of candidates) {
    const rawFrm = readFile(frmPath);
    if (typeof rawFrm !== 'string') continue;
    const parsed = parseFrmToFormModel(rawFrm);
    if (!parsed) continue;
    const uiHtml = renderHtmlFromFormModel(parsed);
    const bindings = parsed.controls
      .map(c => {
        const hasDelta = typeof c.deltaValue === 'number';
        const delta = hasDelta ? c.deltaValue : 1;
        const clamp = delta === -1 ? 'Math.max(0, v)' : 'v';
        const applyVal = hasDelta
          ? `count = ${delta === 0 ? '0' : clamp}; if (display) display.textContent = String(count);`
          : '';
        const isSave = /save/i.test(c.hrHandlerName);
        const isNotify = /notify|alert/i.test(c.hrHandlerName);
        const qId = JSON.stringify(c.id);
        const qHandler = JSON.stringify(c.hrHandlerName);
        const qAppId = JSON.stringify(`app-${cleanAppId}`);
        const qNotifyPrefix = JSON.stringify(`${c.caption}: count=`);
        const qWasmLogPrefix = JSON.stringify(`[HR WASM] ${c.hrHandlerName}() -> `);
        const qHrLogPrefix = JSON.stringify(`[HR] ${c.hrHandlerName}() -> `);
        const sideEffect = isSave
          ? `if (window.hrOs && window.hrOs.vfs) { Promise.resolve(window.hrOs.vfs.writeFile('counter_state.json', JSON.stringify({ count }))).then(() => { if (outEl) outEl.textContent = '[VFS] Saved counter_state.json (count=' + count + ')'; }).catch(e => { if (outEl) outEl.textContent = '[VFS ERR] ' + String(e); }); }`
          : isNotify
            ? `if (window.hrOs && window.hrOs.ui) { window.hrOs.ui.notify(${qNotifyPrefix} + count, 'info'); }`
            : '';
        return (
          `document.getElementById(${qId})?.addEventListener('click', () => { ` +
          `const dbg = window.HR_DEBUG_ENGINE; const outEl = document.getElementById('hr-app-output'); ` +
          `if (dbg) { dbg.interceptOrExecuteEvent(${qAppId}, ${qHandler}, ${qId}, count, ${delta}, window.__vs6_active_source || '', (v, m) => { ${applyVal} if (outEl) outEl.textContent = '[HR] ' + m; ${sideEffect} }); return; } ` +
          `if (window.hrOs && window.hrOs.ipc && typeof window.hrOs.ipc.invokeHr === 'function') { ` +
          `window.hrOs.ipc.invokeHr(${qHandler}, [count]).then(res => { const v = typeof res === 'number' && !isNaN(res) ? res : (${delta === 0 ? '0' : `count + (${delta})`}); ${applyVal} if (outEl) outEl.textContent = ${qWasmLogPrefix} + String(count); ${sideEffect} }).catch(err => { console.warn('[Form1] invokeHr:', err); const v = ${delta === 0 ? '0' : `count + (${delta})`}; ${applyVal} if (outEl) outEl.textContent = ${qHrLogPrefix} + String(count); ${sideEffect} }); return; } ` +
          `const v = ${delta === 0 ? '0' : `count + (${delta})`}; ${applyVal} if (outEl) outEl.textContent = ${qHrLogPrefix} + String(count); ${sideEffect} });`
        );
      })
      .join('\n    ');
    const clientScript = `let count = 0;\n    const display = document.getElementById('count-val');\n    ${bindings}`;
    return { uiHtml, clientScript, formPath: frmPath, controlCount: parsed.controls.length };
  }
  return null;
}
