/**
 * HR-Code 6.0 IDE Visual Form Designer Surface, Toolbox Drag/Drop & Properties Sheet
 * ==================================================================================
 * Extracted from editor.ts & hr_debugger.ts to keep IDE modules clean and well under 850 lines.
 */

import { SELECT_LAST_NAMES_CACHE, WindowManagerInterface } from '../core/types';
import { applySolidSurface } from '../core/surface';
import { hydrateServoToolIcons, refreshServoToolIconBg } from '../ui/vs6_icons';
import { escapeHtmlFast } from '../core/hr_syntax';
import { VFS_INSTANCE } from '../core/vfs';
import { serializeFormModelToFrm } from '../core/hr_form_file';
import {
  VS6_SVG_ICONS,
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsFormControl,
  VsFormModel,
  VsViewMode,
  ensureCodeBehindHandler,
  syncFormControlsIntoHrSource,
} from '../core/hr_debugger';

function sanitizeDesignerColor(raw: string | undefined, fallback: string): string {
  const val = String(raw || '').trim();
  return /^#[0-9a-fA-F]{3,8}$/.test(val) ? val : fallback;
}

function resolveControlBorderCss(kind: VsControlKind, isSelected: boolean): string {
  if (isSelected) return `border:2px dashed ${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};`;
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

const DESIGNER_HEADER_HEIGHT_PX = 18;
const DESIGNER_SLOT_GAP_PX = 6;
const DESIGNER_MARGIN_X_PX = 18;
const DESIGNER_MARGIN_Y_PX = 10;

export function findNonOverlappingControlSlot(
  form: VsFormModel,
  width: number,
  height: number
): { x: number; y: number } {
  const cw = Math.max(240, form.canvasWidth || 320);
  const innerH = Math.max(120, (form.canvasHeight || 208) - DESIGNER_HEADER_HEIGHT_PX);
  const maxX = Math.max(DESIGNER_MARGIN_X_PX, cw - width - 10);
  const collides = (cx: number, cy: number): boolean =>
    form.controls.some(
      existing =>
        cx < existing.x + existing.width + DESIGNER_SLOT_GAP_PX &&
        cx + width + DESIGNER_SLOT_GAP_PX > existing.x &&
        cy < existing.y + existing.height + DESIGNER_SLOT_GAP_PX &&
        cy + height + DESIGNER_SLOT_GAP_PX > existing.y
    );

  const maxBottom = form.controls.reduce(
    (acc, existing) => Math.max(acc, existing.y + existing.height),
    0
  );
  const preferredStartY = maxBottom > 0 ? maxBottom + DESIGNER_SLOT_GAP_PX : DESIGNER_MARGIN_Y_PX;

  for (let cy = preferredStartY; cy + height <= innerH - 4; cy += 8) {
    for (let cx = DESIGNER_MARGIN_X_PX; cx <= maxX; cx += 8) {
      if (!collides(cx, cy)) return { x: cx, y: cy };
    }
  }
  for (let cy = DESIGNER_MARGIN_Y_PX; cy + height <= innerH - 4; cy += 8) {
    for (let cx = DESIGNER_MARGIN_X_PX; cx <= maxX; cx += 8) {
      if (!collides(cx, cy)) return { x: cx, y: cy };
    }
  }
  const grownY = Math.min(280, preferredStartY);
  const neededCanvasH = grownY + height + DESIGNER_HEADER_HEIGHT_PX + 10;
  if (neededCanvasH > (form.canvasHeight || 208)) {
    form.canvasHeight = Math.min(340, neededCanvasH);
    form.height = Math.max(form.height, form.canvasHeight + 168);
  }
  return { x: DESIGNER_MARGIN_X_PX, y: grownY };
}

/**
 * Renders the HR-Code 6.0 Form Designer MDI child window (`Form1 (Form)`).
 */
export function renderVs6FormDesignerHtml(form: VsFormModel): string {
  const cw = form.canvasWidth || 320;
  const ch = form.canvasHeight || 208;
  const safeFormBg = sanitizeDesignerColor(form.bgColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT);
  const isFormSel = form.selectedControlId === 'Form1';
  const controlsHtml = form.controls
    .map(ctrl => {
      const isSel = ctrl.id === form.selectedControlId;
      const borderCss = resolveControlBorderCss(ctrl.kind, isSel);
      const safeCap = escapeHtmlFast(ctrl.caption);
      const safeName = escapeHtmlFast(ctrl.name);
      const safeCtrlBg = sanitizeDesignerColor(ctrl.bgColor, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON);
      const safeCtrlFg = sanitizeDesignerColor(ctrl.fgColor, VS6_THEME_CONSTANTS.INK_PRIMARY);
      const handleDots = isSel
        ? `<span style="position:absolute;top:-3px;left:-3px;width:5px;height:5px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};border:1px solid #ffffff;"></span>` +
          `<span style="position:absolute;top:-3px;right:-3px;width:5px;height:5px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};border:1px solid #ffffff;"></span>` +
          `<span style="position:absolute;bottom:-3px;left:-3px;width:5px;height:5px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};border:1px solid #ffffff;"></span>` +
          `<span class="vs6-ctrl-resize-se" data-ctrl-id="${escapeHtmlFast(ctrl.id)}" title="Drag to resize ${safeName}" style="position:absolute;bottom:-4px;right:-4px;width:7px;height:7px;background-color:#facc15;border:1px solid #000000;cursor:nwse-resize;z-index:10;"></span>`
        : '';
      let ctrlInner = `<span>${safeCap}</span>`;
      let align = ctrl.kind === VsControlKind.Label ? 'flex-start' : 'center';
      const fontSz =
        ctrl.kind === VsControlKind.CounterDisplay
          ? '24px'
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
        ctrlInner = `<span style="display:inline-flex;width:100%;justify-content:space-between;align-items:center;padding:0 2px;"><span>${safeCap}</span><span style="font-size:8px;">&#9660;</span></span>`;
      } else if (ctrl.kind === VsControlKind.ListBox) {
        ctrlInner = `<div style="display:flex;flex-direction:column;width:100%;font-size:9px;color:#0f172a;"><div style="background:#316ac5;color:#ffffff;padding:0 2px;">Item 1</div><div style="padding:0 2px;">Item 2</div><div style="padding:0 2px;">Item 3</div></div>`;
        align = 'flex-start';
      } else if (ctrl.kind === VsControlKind.Frame) {
        ctrlInner = `<span style="position:absolute;top:-7px;left:8px;background:${safeFormBg};padding:0 4px;font-size:9.5px;color:#003c74;">${safeCap}</span>`;
        align = 'flex-start';
      } else if (ctrl.kind === VsControlKind.PictureBox) {
        ctrlInner = `<span style="display:inline-flex;align-items:center;gap:4px;"><span style="font-size:10px;">${VS6_SVG_ICONS.toolPicture}</span><span style="font-size:9.5px;">${safeCap}</span></span>`;
      } else if (ctrl.kind === VsControlKind.Timer) {
        ctrlInner = `<span style="display:inline-flex;align-items:center;gap:4px;"><span style="font-size:10px;">${VS6_SVG_ICONS.toolTimer}</span><span style="font-size:9px;">${safeName}</span></span>`;
      } else if (ctrl.kind === VsControlKind.ProgressBar) {
        ctrlInner = `<div style="position:relative;width:100%;height:100%;display:flex;align-items:center;"><div style="position:absolute;left:0;top:1px;bottom:1px;width:72%;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};"></div><span style="position:relative;width:100%;text-align:center;font-size:9px;color:#ffffff;">${safeCap}</span></div>`;
      }
      return (
        `<div class="vs6-form-ctrl" data-ctrl-id="${escapeHtmlFast(ctrl.id)}" title="Click to select ${safeName} &#8226; Drag corner to resize &#8226; Del to remove &#8226; Double-click for HR Code (${escapeHtmlFast(ctrl.hrHandlerName)})" ` +
        `style="position:absolute;left:${Number(ctrl.x) || 0}px;top:${Number(ctrl.y) || 0}px;width:${Number(ctrl.width) || 40}px;height:${Number(ctrl.height) || 20}px;background-color:${safeCtrlBg};color:${safeCtrlFg};${borderCss}display:flex;align-items:center;justify-content:${align};font-size:${fontSz};${extraFontCss}font-weight:bold;cursor:move;user-select:none;box-sizing:border-box;padding:0 4px;">` +
        `${handleDots}${ctrlInner}` +
        `</div>`
      );
    })
    .join('');

  return (
    `<div style="width:100%;height:100%;background-color:${VS6_THEME_CONSTANTS.BG_MDI_WORKSPACE};padding:6px;box-sizing:border-box;display:flex;flex-direction:column;align-items:center;justify-content:center;overflow:auto;">` +
    `<div id="vs6-form-window" style="position:relative;width:${cw}px;height:${ch}px;background-color:${VS6_THEME_CONSTANTS.BG_FORM_DEFAULT};border-top:2px solid #ffffff;border-left:2px solid #ffffff;border-right:2px solid ${VS6_THEME_CONSTANTS.BORDER_DARKER};border-bottom:2px solid ${VS6_THEME_CONSTANTS.BORDER_DARKER};${isFormSel ? `outline:2px dashed ${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};` : ''}display:flex;flex-direction:column;box-sizing:border-box;margin:0 auto;flex-shrink:0;">` +
    `<div id="vs6-form-header" style="height:18px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};color:#ffffff;display:flex;align-items:center;justify-content:space-between;padding:0 6px;font-size:10px;font-weight:bold;cursor:pointer;">` +
    `<span id="vs6-form-header-title" style="display:flex;align-items:center;gap:4px;">${VS6_SVG_ICONS.viewForm}<span>${VS6_THEME_CONSTANTS.FORM_NAME} (${escapeHtmlFast(form.title)} &#8212; ${form.width}x${form.height})</span></span>` +
    `<span style="font-size:9px;color:#dbeafe;">Drag Corner: Resize</span>` +
    `</div>` +
    `<div id="vs6-form-canvas" style="position:relative;flex:1;background-color:${safeFormBg};overflow:hidden;">` +
    `${controlsHtml}` +
    `</div>` +
    `<div id="vs6-form-resize-e" data-form-dir="e" title="Drag to resize Form1 width" style="position:absolute;top:18px;right:-4px;bottom:8px;width:7px;cursor:ew-resize;z-index:20;"></div>` +
    `<div id="vs6-form-resize-s" data-form-dir="s" title="Drag to resize Form1 height" style="position:absolute;left:8px;right:8px;bottom:-4px;height:7px;cursor:ns-resize;z-index:20;"></div>` +
    `<div id="vs6-form-resize-se" data-form-dir="se" title="Drag to resize Form1 (${form.width}x${form.height})" style="position:absolute;right:-4px;bottom:-4px;width:9px;height:9px;background-color:${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE};border:1px solid #ffffff;cursor:nwse-resize;z-index:25;"></div>` +
    `</div>` +
    `</div>`
  );
}

/**
 * Renders the HR-Code 6.0 Properties Window (`Properties - <Control or Form1>`) with zero duplicate static IDs.
 */
export function renderVs6PropertiesHtml(form: VsFormModel): string {
  const inputStyle =
    'width:100%;border:none;background-color:#ffffff;color:#000000;font-size:9px;padding:0 3px;line-height:1.25;outline:none;box-sizing:border-box;';
  if (form.selectedControlId === 'Form1' || form.controls.length === 0) {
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
  const ctrl = form.controls.find(c => c.id === form.selectedControlId) || form.controls[0];
  if (!ctrl) return '';
  return (
    `<div style="display:flex;flex-direction:column;font-size:9px;line-height:1.25;color:#000000;background-color:#ffffff;border:1px solid #808080;">` +
    `<div style="background-color:#e4e0d8;padding:1px 4px;font-weight:bold;border-bottom:1px solid #aca899;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtmlFast(ctrl.name)} (${escapeHtmlFast(ctrl.kind)})</div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Name</span><span style="flex:1;min-width:0;padding:1px 3px;font-family:monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtmlFast(ctrl.name)}</span></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Caption</span><input class="vs6-prop-input" data-prop="caption" value="${escapeHtmlFast(ctrl.caption)}" style="${inputStyle}" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Color</span><input class="vs6-prop-input" data-prop="bgColor" value="${escapeHtmlFast(ctrl.bgColor)}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Width</span><input class="vs6-prop-input" data-prop="width" value="${ctrl.width}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Height</span><input class="vs6-prop-input" data-prop="height" value="${ctrl.height}" style="${inputStyle}font-family:monospace;" /></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Pos X,Y</span><span class="vs6-prop-pos-val" style="flex:1;min-width:0;padding:1px 3px;font-family:monospace;white-space:nowrap;">${ctrl.x}, ${ctrl.y}</span></div>` +
    `<div style="display:flex;border-bottom:1px solid #e2e8f0;"><span style="width:42px;flex-shrink:0;background-color:#f1f5f9;padding:1px 3px;border-right:1px solid #cbd5e1;">Handler</span><span style="flex:1;min-width:0;padding:1px 3px;color:#0369a1;font-weight:bold;font-size:8.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtmlFast(ctrl.hrHandlerName)}</span></div>` +
    `<div style="display:flex;gap:2px;margin:2px;">` +
    `<button class="vs6-prop-jump-code" style="flex:1;background-color:#ece9d8;border:1px solid #000080;color:#000080;font-size:9px;font-weight:bold;padding:1px 3px;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:2px;">${VS6_SVG_ICONS.viewCode}<span>Code</span></button>` +
    `<button id="vs6-prop-delete-ctrl" title="Remove selected control from Form1 (Del)" style="background-color:#fee2e2;border:1px solid #dc2626;color:#991b1b;font-size:9px;font-weight:bold;padding:1px 5px;cursor:pointer;">Del</button>` +
    `</div>` +
    `</div>`
  );
}

/**
 * Binds drag-repositioning (syncing source on mouseup!), control drag-resizing,
 * Form1 drag-resizing, and Toolbox drag/drop onto `#vs6-form-canvas`.
 */
export function bindVs6FormDesignerInteractions(
  formDesignerEl: HTMLElement,
  formModel: VsFormModel,
  propsContainer: HTMLElement | null,
  objSelect: HTMLSelectElement | null,
  onSyncSource: () => void,
  onRefreshForm: () => void,
  onJumpToCode: (ctrl: VsFormControl) => void,
  onDropToolboxControl?: (tool: VsControlKind, x: number, y: number) => void
): void {
  const formWinEl = formDesignerEl.querySelector('#vs6-form-window') as HTMLElement | null;
  const formCanvasEl = formDesignerEl.querySelector('#vs6-form-canvas') as HTMLElement | null;
  const formHeaderEl = formDesignerEl.querySelector('#vs6-form-header') as HTMLElement | null;
  const selectForm1 = (e: MouseEvent) => {
    if ((e.target as HTMLElement)?.closest('.vs6-form-ctrl')) return;
    formModel.selectedControlId = 'Form1';
    if (objSelect) objSelect.value = 'Form1';
    onRefreshForm();
  };
  if (formCanvasEl) {
    formCanvasEl.onclick = selectForm1;
    formCanvasEl.ondragover = (ev: DragEvent) => {
      ev.preventDefault();
    };
    formCanvasEl.ondrop = (ev: DragEvent) => {
      ev.preventDefault();
      const rawTool = ev.dataTransfer?.getData('text/plain') || '';
      if (!rawTool || rawTool === VsControlKind.Pointer || !onDropToolboxControl) return;
      const rect = formCanvasEl.getBoundingClientRect();
      const dropX = Math.max(4, Math.round(ev.clientX - rect.left - 32));
      const dropY = Math.max(4, Math.round(ev.clientY - rect.top - 12));
      onDropToolboxControl(rawTool as VsControlKind, dropX, dropY);
    };
  }
  if (formHeaderEl) formHeaderEl.onclick = selectForm1;

  formDesignerEl.querySelectorAll('[data-form-dir]').forEach(hEl => {
    const handle = hEl as HTMLElement;
    const dir = handle.getAttribute('data-form-dir') || 'se';
    handle.onmousedown = (downEvt: MouseEvent) => {
      downEvt.stopPropagation();
      downEvt.preventDefault();
      const startX = downEvt.clientX;
      const startY = downEvt.clientY;
      const origCW = formModel.canvasWidth || 316;
      const origCH = formModel.canvasHeight || 212;
      const onMove = (moveEvt: MouseEvent) => {
        const dx = moveEvt.clientX - startX;
        const dy = moveEvt.clientY - startY;
        if (dir.includes('e')) {
          formModel.canvasWidth = Math.max(200, Math.min(640, origCW + dx));
          formModel.width = formModel.canvasWidth + 144;
          if (formWinEl) formWinEl.style.width = `${formModel.canvasWidth}px`;
        }
        if (dir.includes('s')) {
          formModel.canvasHeight = Math.max(140, Math.min(480, origCH + dy));
          formModel.height = formModel.canvasHeight + 168;
          if (formWinEl) formWinEl.style.height = `${formModel.canvasHeight}px`;
        }
        const hdrTitle = formDesignerEl.querySelector('#vs6-form-header-title span:last-child');
        if (hdrTitle) {
          hdrTitle.textContent = `${VS6_THEME_CONSTANTS.FORM_NAME} (${formModel.title} — ${formModel.width}x${formModel.height})`;
        }
      };
      const onUp = () => {
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
        onSyncSource();
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
  });

  formDesignerEl.querySelectorAll('.vs6-ctrl-resize-se').forEach(rh => {
    const rhEl = rh as HTMLElement;
    const ctrlId = rhEl.getAttribute('data-ctrl-id') || '';
    const ctrl = formModel.controls.find(c => c.id === ctrlId);
    if (!ctrl) return;
    rhEl.onmousedown = (downEvt: MouseEvent) => {
      downEvt.stopPropagation();
      downEvt.preventDefault();
      const startX = downEvt.clientX;
      const startY = downEvt.clientY;
      const origW = ctrl.width;
      const origH = ctrl.height;
      const ctrlBox = rhEl.closest('.vs6-form-ctrl') as HTMLElement | null;
      const onMove = (moveEvt: MouseEvent) => {
        ctrl.width = Math.max(28, Math.min(360, origW + (moveEvt.clientX - startX)));
        ctrl.height = Math.max(16, Math.min(220, origH + (moveEvt.clientY - startY)));
        if (ctrlBox) {
          ctrlBox.style.width = `${ctrl.width}px`;
          ctrlBox.style.height = `${ctrl.height}px`;
        }
      };
      const onUp = () => {
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
        onSyncSource();
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
  });

  formDesignerEl.querySelectorAll('.vs6-form-ctrl').forEach(el => {
    const ctrlId = el.getAttribute('data-ctrl-id') || '';
    const ctrl = formModel.controls.find(c => c.id === ctrlId);
    if (!ctrl) return;
    const htmlEl = el as HTMLElement;
    htmlEl.onclick = e => {
      e.stopPropagation();
      formModel.selectedControlId = ctrl.id;
      if (objSelect) objSelect.value = ctrl.name;
      onRefreshForm();
    };
    htmlEl.ondblclick = e => {
      e.stopPropagation();
      formModel.selectedControlId = ctrl.id;
      onJumpToCode(ctrl);
    };
    htmlEl.onmousedown = (downEvt: MouseEvent) => {
      if (downEvt.button !== 0 || (downEvt.target as HTMLElement)?.classList.contains('vs6-ctrl-resize-se')) {
        return;
      }
      const startX = downEvt.clientX;
      const startY = downEvt.clientY;
      const origX = ctrl.x;
      const origY = ctrl.y;
      let didMove = false;
      const maxX = Math.max(240, (formModel.canvasWidth || 316) - ctrl.width - 4);
      const maxY = Math.max(165, (formModel.canvasHeight || 212) - ctrl.height - 22);
      const onMove = (moveEvt: MouseEvent) => {
        const dx = moveEvt.clientX - startX;
        const dy = moveEvt.clientY - startY;
        if (Math.abs(dx) > 2 || Math.abs(dy) > 2) {
          didMove = true;
          ctrl.x = Math.max(0, Math.min(maxX, origX + dx));
          ctrl.y = Math.max(0, Math.min(maxY, origY + dy));
          htmlEl.style.left = `${ctrl.x}px`;
          htmlEl.style.top = `${ctrl.y}px`;
          const posVal = propsContainer?.querySelector('.vs6-prop-pos-val');
          if (posVal) posVal.textContent = `${ctrl.x}, ${ctrl.y}`;
        }
      };
      const onUp = () => {
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
        if (didMove) {
          onSyncSource();
        }
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    };
  });
}

export interface EditorDesignerHost {
  body: HTMLElement;
  textarea: HTMLTextAreaElement;
  formDesignerEl: HTMLElement | null;
  propsContainer: HTMLElement | null;
  objSelect: HTMLSelectElement | null;
  procSelect: HTMLSelectElement | null;
  logLines: HTMLElement | null;
  posInfo: HTMLElement | null;
  wm: WindowManagerInterface | undefined;
  formModel: VsFormModel;
  getViewMode: () => VsViewMode;
  switchViewMode: (mode: VsViewMode) => void;
  syncSyntaxView: () => void;
  setCursorPosition: (line: number, col: number) => void;
}

export interface EditorDesignerController {
  renderFormSurface: (forceRebuild?: boolean) => void;
  bindPropertiesSheetControls: (forceRebuild?: boolean) => void;
  syncObjectSelectOptions: () => void;
  deleteSelectedControl: () => void;
}

export function createEditorDesignerController(host: EditorDesignerHost): EditorDesignerController {
  const {
    body,
    textarea,
    formDesignerEl,
    propsContainer,
    objSelect,
    procSelect,
    logLines,
    posInfo,
    wm,
    formModel,
  } = host;

  const syncObjectSelectOptions = (): void => {
    if (!objSelect) return;
    const curVal = objSelect.value;
    const selCtrl = formModel.controls.find(c => c.id === formModel.selectedControlId);
    const expectedNames = [...formModel.controls.map(c => c.name), 'Form1', selCtrl?.name || ''].join(',');
    if (SELECT_LAST_NAMES_CACHE.get(objSelect) !== expectedNames) {
      SELECT_LAST_NAMES_CACHE.set(objSelect, expectedNames);
      const opts = formModel.controls.map(
        c =>
          `<option value="${escapeHtmlFast(c.name)}"${c.id === formModel.selectedControlId ? ' selected' : ''}>${escapeHtmlFast(c.name)}</option>`
      );
      opts.push(`<option value="Form1"${formModel.selectedControlId === 'Form1' ? ' selected' : ''}>(Form1)</option>`);
      objSelect.innerHTML = opts.join('');
    }
    if (selCtrl) objSelect.value = selCtrl.name;
    else if (curVal) objSelect.value = curVal;
  };

  const jumpToControlCodeBehind = (ctrl: VsFormControl, procSuffix?: string): void => {
    if (procSuffix) {
      ctrl.hrHandlerName = `${ctrl.name}_${procSuffix}`;
    }
    const res = ensureCodeBehindHandler(formModel, ctrl, textarea.value);
    textarea.value = res.updatedSource;
    host.setCursorPosition(res.firstBodyLine, 3);
    if (typeof window !== 'undefined') {
      window.__vs6_active_source = textarea.value;
    }
    bindPropertiesSheetControls();
    host.switchViewMode(VsViewMode.CodeBehind);
    if (posInfo) posInfo.textContent = `Ln ${res.firstBodyLine}, Col 3`;
    if (logLines) {
      logLines.innerHTML =
        `<div style="color:${VS6_THEME_CONSTANTS.INK_WARN};font-weight:bold;">&#9889; [VS6 AUTO-FORWARD] Bound ${escapeHtmlFast(ctrl.name)} (${escapeHtmlFast(ctrl.id)}).onclick &#8594; Form1.hr!${escapeHtmlFast(ctrl.hrHandlerName)}() at Line ${res.handlerLine}</div>` +
        `<div style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};">Click the left gutter on Line ${res.firstBodyLine} (or press F9) to set a breakpoint in HR-Lang!</div>`;
    }
  };

  let nextControlSeq = formModel.controls.reduce((acc, ctrl) => {
    const m = /(\d+)$/.exec(ctrl.name) || /(\d+)$/.exec(ctrl.id);
    const parsed = m ? parseInt(m[1], 10) : 0;
    return Math.max(acc, isNaN(parsed) ? 0 : parsed);
  }, formModel.controls.length);

  const addToolboxControl = (tool: VsControlKind, customX?: number, customY?: number): void => {
    nextControlSeq = Math.max(nextControlSeq, formModel.controls.length) + 1;
    const idx = nextControlSeq;
    const prefixMap: Record<string, [string, string, string, string]> = {
      [VsControlKind.CommandButton]: [
        `Command${idx}`,
        `Action ${idx}`,
        VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.Label]: [
        `Label${idx}`,
        `Label ${idx}`,
        VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.TextBox]: [
        `Text${idx}`,
        `Input ${idx}`,
        VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.CounterDisplay]: [
        `Counter${idx}`,
        '0',
        VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE,
      ],
      [VsControlKind.ProgressBar]: [
        `Progress${idx}`,
        '75%',
        VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE,
      ],
      [VsControlKind.CheckBox]: [
        `Check${idx}`,
        `Check ${idx}`,
        VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.OptionButton]: [
        `Option${idx}`,
        `Option ${idx}`,
        VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.ComboBox]: [
        `Combo${idx}`,
        `Combo ${idx}`,
        VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.ListBox]: [
        `List${idx}`,
        `List ${idx}`,
        VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
      [VsControlKind.Frame]: [
        `Frame${idx}`,
        `Frame ${idx}`,
        VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
        VS6_THEME_CONSTANTS.INK_ACCENT_BLUE,
      ],
      [VsControlKind.PictureBox]: [
        `Picture${idx}`,
        `Picture ${idx}`,
        VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        VS6_THEME_CONSTANTS.INK_MUTED,
      ],
      [VsControlKind.Timer]: [
        `Timer${idx}`,
        `Timer ${idx}`,
        VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
        VS6_THEME_CONSTANTS.INK_PRIMARY,
      ],
    };
    const [cName, cCap, cBg, cFg] = prefixMap[tool] || [
      `Control${idx}`,
      `Field ${idx}`,
      VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
      VS6_THEME_CONSTANTS.INK_PRIMARY,
    ];
    const isContainer =
      tool === VsControlKind.Frame || tool === VsControlKind.PictureBox || tool === VsControlKind.ListBox;
    const isSmall = tool === VsControlKind.Timer;
    const ctrlW = isContainer ? 120 : isSmall ? 28 : 88;
    const ctrlH = isContainer ? 56 : isSmall ? 28 : 24;
    const autoSlot =
      typeof customX === 'number' && typeof customY === 'number'
        ? { x: customX, y: customY }
        : findNonOverlappingControlSlot(formModel, ctrlW, ctrlH);
    const handlerName = tool === VsControlKind.Timer ? `${cName}_Timer` : `${cName}_Click`;
    const newCtrl: VsFormControl = {
      id: `ctrl-${tool}-${idx}`,
      name: cName,
      kind: tool,
      caption: cCap,
      x: typeof customX === 'number' ? customX : autoSlot.x,
      y: typeof customY === 'number' ? customY : autoSlot.y,
      width: ctrlW,
      height: ctrlH,
      bgColor: cBg,
      fgColor: cFg,
      hrHandlerName: handlerName,
    };
    formModel.controls.push(newCtrl);
    formModel.selectedControlId = newCtrl.id;
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    host.switchViewMode(VsViewMode.FormDesigner);
    renderFormSurface(true);
    if (logLines) {
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};">+ Added <b>${escapeHtmlFast(newCtrl.name)}</b> (${escapeHtmlFast(tool)}) at (${newCtrl.x}, ${newCtrl.y}) &amp; synced Form1.hr!${escapeHtmlFast(newCtrl.hrHandlerName)}().</div>`;
    }
    if (wm) wm.notify(`Added ${newCtrl.name} to Form1`, 'info', VS6_THEME_CONSTANTS.IDE_TITLE_BASE);
  };

  const deleteSelectedControl = (): void => {
    const selId = formModel.selectedControlId;
    if (!selId || selId === 'Form1') return;
    const idx = formModel.controls.findIndex(c => c.id === selId);
    if (idx === -1) return;
    const [removed] = formModel.controls.splice(idx, 1);
    if (!formModel.removedControlIds) formModel.removedControlIds = [];
    if (!formModel.removedControlIds.includes(removed.id)) {
      formModel.removedControlIds.push(removed.id);
    }
    formModel.selectedControlId = formModel.controls[0]?.id || 'Form1';
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    if (host.getViewMode() === VsViewMode.FormDesigner) renderFormSurface(true);
    else {
      bindPropertiesSheetControls(true);
      syncObjectSelectOptions();
      host.syncSyntaxView();
    }
    if (logLines) {
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_ERROR};">&#10005; Removed control <b>${escapeHtmlFast(removed.name)}</b> (${escapeHtmlFast(removed.id)}) from Form1 &amp; updated Form1.hr.</div>`;
    }
    if (wm) wm.notify(`Removed ${removed.name} from Form1`, 'info', VS6_THEME_CONSTANTS.IDE_TITLE_BASE);
  };

  const bindPropertiesSheetControls = (forceRebuild: boolean = true): void => {
    if (!propsContainer) return;
    if (forceRebuild || !propsContainer.querySelector('.vs6-prop-input')) {
      propsContainer.innerHTML = renderVs6PropertiesHtml(formModel);
      hydrateServoToolIcons(propsContainer, '.vs6-prop-jump-code', '#ece9d8');
    }
    const jumpBtn = propsContainer.querySelector('.vs6-prop-jump-code') as HTMLElement | null;
    if (jumpBtn) {
      jumpBtn.onclick = () => {
        const ctrl = formModel.controls.find(c => c.id === formModel.selectedControlId) || formModel.controls[0];
        if (ctrl) jumpToControlCodeBehind(ctrl);
        else host.switchViewMode(VsViewMode.CodeBehind);
      };
    }
    const delBtn = propsContainer.querySelector('#vs6-prop-delete-ctrl') as HTMLElement | null;
    if (delBtn) delBtn.onclick = () => deleteSelectedControl();

    propsContainer.querySelectorAll('.vs6-prop-input').forEach(inp => {
      const inputEl = inp as HTMLInputElement;
      inputEl.oninput = () => {
        const prop = inputEl.getAttribute('data-prop');
        const formWinEl = formDesignerEl?.querySelector('#vs6-form-window') as HTMLElement | null;
        const formCanvasEl = formDesignerEl?.querySelector('#vs6-form-canvas') as HTMLElement | null;
        if (prop === 'formTitle') {
          formModel.title = inputEl.value;
        } else if (prop === 'formBg') {
          formModel.bgColor = inputEl.value;
          if (formCanvasEl) applySolidSurface(formCanvasEl, formModel.bgColor);
        } else if (prop === 'formWidth') {
          const nw = Math.max(240, Math.min(960, parseInt(inputEl.value, 10) || 460));
          formModel.width = nw;
          formModel.canvasWidth = Math.max(200, nw - 144);
          if (formWinEl) formWinEl.style.width = `${formModel.canvasWidth}px`;
        } else if (prop === 'formHeight') {
          const nh = Math.max(180, Math.min(720, parseInt(inputEl.value, 10) || 380));
          formModel.height = nh;
          formModel.canvasHeight = Math.max(140, nh - 168);
          if (formWinEl) formWinEl.style.height = `${formModel.canvasHeight}px`;
        } else {
          const ctrl = formModel.controls.find(c => c.id === formModel.selectedControlId);
          if (!ctrl) return;
          const ctrlEl = formDesignerEl?.querySelector(
            `.vs6-form-ctrl[data-ctrl-id="${ctrl.id}"]`
          ) as HTMLElement | null;
          if (prop === 'caption') {
            ctrl.caption = inputEl.value;
            const span = ctrlEl?.querySelector('span:last-child');
            if (span) span.textContent = ctrl.caption;
          } else if (prop === 'bgColor') {
            ctrl.bgColor = inputEl.value;
            if (ctrlEl) applySolidSurface(ctrlEl, ctrl.bgColor);
          } else if (prop === 'width') {
            ctrl.width = Math.max(24, Math.min(480, parseInt(inputEl.value, 10) || ctrl.width));
            if (ctrlEl) ctrlEl.style.width = `${ctrl.width}px`;
          } else if (prop === 'height') {
            ctrl.height = Math.max(16, Math.min(320, parseInt(inputEl.value, 10) || ctrl.height));
            if (ctrlEl) ctrlEl.style.height = `${ctrl.height}px`;
          }
          const posVal = propsContainer.querySelector('.vs6-prop-pos-val');
          if (posVal) posVal.textContent = `${ctrl.x}, ${ctrl.y} (${ctrl.width}x${ctrl.height})`;
        }
        textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
        if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
        if (host.getViewMode() === VsViewMode.CodeBehind) host.syncSyntaxView();
      };
    });
  };

  const renderFormSurface = (forceRebuild: boolean = true): void => {
    if (!formDesignerEl) return;
    if (forceRebuild || !formDesignerEl.querySelector('#vs6-form-window')) {
      formDesignerEl.innerHTML = renderVs6FormDesignerHtml(formModel);
      bindPropertiesSheetControls(true);
      syncObjectSelectOptions();
    } else {
      bindPropertiesSheetControls(false);
    }
    bindVs6FormDesignerInteractions(
      formDesignerEl,
      formModel,
      propsContainer,
      objSelect,
      () => {
        textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
        if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
        if (typeof VFS_INSTANCE !== 'undefined' && typeof serializeFormModelToFrm === 'function') {
          const frmText = serializeFormModelToFrm(formModel, 'Form1');
          VFS_INSTANCE.writeFile('/mnt/exfat/Form1.frm', frmText);
          VFS_INSTANCE.writeFile('/tmp/Form1.frm', frmText);
        }
        bindPropertiesSheetControls(true);
      },
      () => renderFormSurface(true),
      jumpToControlCodeBehind,
      (tool, dx, dy) => addToolboxControl(tool, dx, dy)
    );
  };

  body.querySelectorAll('.vs6-tool-btn').forEach(btn => {
    const btnEl = btn as HTMLElement;
    const tool = (btnEl.getAttribute('data-tool') || 'pointer') as VsControlKind;
    if (tool !== VsControlKind.Pointer) {
      btnEl.setAttribute('draggable', 'true');
      btnEl.ondragstart = (ev: DragEvent) => {
        ev.dataTransfer?.setData('text/plain', tool);
      };
    }
    btnEl.onclick = () => {
      body.querySelectorAll('.vs6-tool-btn').forEach(b => {
        const nextBg = b === btnEl ? '#ffffff' : '#d4d0c8';
        applySolidSurface(b as HTMLElement, nextBg);
        refreshServoToolIconBg(b as HTMLElement, nextBg);
      });
      if (tool === VsControlKind.Pointer) {
        host.switchViewMode(VsViewMode.FormDesigner);
        return;
      }
      addToolboxControl(tool);
    };
  });

  if (objSelect) {
    objSelect.onchange = () => {
      const name = objSelect.value;
      const proc = procSelect?.value || 'Click';
      if (name === 'Form1') {
        const fakeCtrl: VsFormControl = {
          id: 'vs6-form-canvas',
          name: 'Form1',
          kind: VsControlKind.Label,
          caption: formModel.title,
          x: 0,
          y: 0,
          width: formModel.width,
          height: formModel.height,
          bgColor: formModel.bgColor,
          fgColor: '#ffffff',
          hrHandlerName: `Form1_${proc}`,
        };
        jumpToControlCodeBehind(fakeCtrl, proc);
        return;
      }
      const ctrl = formModel.controls.find(c => c.name === name);
      if (ctrl) {
        formModel.selectedControlId = ctrl.id;
        jumpToControlCodeBehind(ctrl, proc);
      }
    };
  }
  if (procSelect) {
    procSelect.onchange = () => {
      const proc = procSelect.value || 'Click';
      const ctrl = formModel.controls.find(c => c.id === formModel.selectedControlId) || formModel.controls[0];
      if (ctrl) jumpToControlCodeBehind(ctrl, proc);
    };
  }

  return {
    renderFormSurface,
    bindPropertiesSheetControls,
    syncObjectSelectOptions,
    deleteSelectedControl,
  };
}
