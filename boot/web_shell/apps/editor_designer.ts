/**
 * HR-Code 6.0 IDE Visual Form Designer Interactions, Multi-Select & Properties Sheet
 * ==================================================================================
 * Classic visual form designer with single + multi-control selection (Shift/Ctrl-Click,
 * rubber-band marquee drag, Ctrl+A), group drag/nudge/duplicate/delete, one-click layout
 * alignment, 8-handle resizing, 4px grid + magnetic guides, undo/redo (Ctrl+Z/Y), and
 * live bidirectional Properties <-> .frm <-> .hr synchronization.
 */

import { SELECT_LAST_NAMES_CACHE, WindowManagerInterface } from '../core/types';
import { applySolidSurface } from '../core/surface';
import { hydrateServoToolIcons, refreshServoToolIconBg } from '../ui/vs6_icons';
import { escapeHtmlFast } from '../core/hr_syntax';
import {
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsFormControl,
  VsFormModel,
  VsViewMode,
  ensureCodeBehindHandler,
  getSelectedControlIds,
  syncFormControlsIntoHrSource,
} from '../core/hr_debugger';
import { applyDesignerControlPropertyEdit } from './editor_new_project';
import {
  CTRL_RESIZE_HANDLES,
  FormAlignOp,
  applyMultiControlAlignment,
  renderDesignerControlHandlesHtml,
  renderVs6FormDesignerHtml,
  renderVs6PropertiesHtml,
  resolveDesignerControlBorderCss,
} from '../core/hr_form_file';

export { CTRL_RESIZE_HANDLES, renderVs6FormDesignerHtml, renderVs6PropertiesHtml };

type ResizeDir = 'nw' | 'n' | 'ne' | 'e' | 'se' | 's' | 'sw' | 'w';

const DESIGNER_HEADER_HEIGHT_PX = 18;
const DESIGNER_SLOT_GAP_PX = 6;
const DESIGNER_MARGIN_X_PX = 16;
const DESIGNER_MARGIN_Y_PX = 12;
const GRID_SNAP_PX = 4;
const MAGNETIC_SNAP_TOL_PX = 5;
const DRAG_THRESHOLD_PX = 4;
const DOUBLE_TAP_WINDOW_MS = 340;
const DOUBLE_TAP_MAX_DIST_PX = 6;
const POST_DRAG_DBLCLICK_COOLDOWN_MS = 500;
const MIN_CTRL_W = 24;
const MIN_CTRL_H = 16;
const MAX_FORM_UNDO = 40;

function sanitizeDesignerColor(raw: string | undefined, fallback: string): string {
  const val = String(raw || '').trim();
  return /^#[0-9a-fA-F]{3,8}$/.test(val) ? val : fallback;
}

function snapToGrid(val: number, freeform: boolean): number {
  if (freeform) return Math.round(val);
  return Math.round(val / GRID_SNAP_PX) * GRID_SNAP_PX;
}

function clampCanvasInnerSize(form: VsFormModel): { innerW: number; innerH: number } {
  const innerW = Math.max(180, (form.canvasWidth || 320) - 4);
  const innerH = Math.max(110, (form.canvasHeight || 208) - DESIGNER_HEADER_HEIGHT_PX - 4);
  return { innerW, innerH };
}

function setFormSelection(form: VsFormModel, ids: string[], primaryId?: string): void {
  const valid = new Set(form.controls.map(c => c.id));
  const clean = Array.from(new Set(ids.filter(id => valid.has(id))));
  form.selectedControlIds = clean;
  if (clean.length === 0) {
    form.selectedControlId = 'Form1';
  } else if (primaryId && clean.includes(primaryId)) {
    form.selectedControlId = primaryId;
  } else {
    form.selectedControlId = clean[clean.length - 1];
  }
}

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
  const maxBottom = form.controls.reduce((acc, existing) => Math.max(acc, existing.y + existing.height), 0);
  const preferredStartY = maxBottom > 0 ? snapToGrid(maxBottom + DESIGNER_SLOT_GAP_PX, false) : DESIGNER_MARGIN_Y_PX;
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

function computeMagneticSnap(
  form: VsFormModel,
  activeCtrl: VsFormControl,
  rawX: number,
  rawY: number,
  freeform: boolean,
  excludeIds: ReadonlySet<string>
): { x: number; y: number; guideX: number | null; guideY: number | null } {
  let x = snapToGrid(rawX, freeform);
  let y = snapToGrid(rawY, freeform);
  let guideX: number | null = null;
  let guideY: number | null = null;
  if (freeform) return { x, y, guideX, guideY };

  let bestDx = MAGNETIC_SNAP_TOL_PX + 1;
  let bestDy = MAGNETIC_SNAP_TOL_PX + 1;
  const w = activeCtrl.width;
  const h = activeCtrl.height;
  for (const other of form.controls) {
    if (excludeIds.has(other.id)) continue;
    const xCandidates: Array<[number, number]> = [
      [other.x, other.x],
      [other.x + other.width - w, other.x + other.width],
      [other.x + Math.round((other.width - w) / 2), other.x + Math.round(other.width / 2)],
    ];
    for (const [snappedX, gLineX] of xCandidates) {
      const diff = Math.abs(rawX - snappedX);
      if (diff < bestDx) { bestDx = diff; x = snappedX; guideX = gLineX; }
    }
    const yCandidates: Array<[number, number]> = [
      [other.y, other.y],
      [other.y + other.height - h, other.y + other.height],
      [other.y + Math.round((other.height - h) / 2), other.y + Math.round(other.height / 2)],
    ];
    for (const [snappedY, gLineY] of yCandidates) {
      const diff = Math.abs(rawY - snappedY);
      if (diff < bestDy) { bestDy = diff; y = snappedY; guideY = gLineY; }
    }
  }
  return { x, y, guideX, guideY };
}

/**
 * Binds single + multi-selection, rubber-band marquee drag, group drag, 8-handle resizing,
 * Form1 resizing, magnetic snap guides, live geometry HUD, and strict double-click/tap jump-to-code.
 */
export function bindVs6FormDesignerInteractions(
  formDesignerEl: HTMLElement,
  formModel: VsFormModel,
  propsContainer: HTMLElement | null,
  objSelect: HTMLSelectElement | null,
  onSyncSource: () => void,
  onSelectionChanged: () => void,
  onJumpToCode: (ctrl: VsFormControl) => void,
  onDropToolboxControl?: (tool: VsControlKind, x: number, y: number) => void,
  onBeforeMutate?: () => void
): void {
  const formWinEl = formDesignerEl.querySelector('#vs6-form-window') as HTMLElement | null;
  const formCanvasEl = formDesignerEl.querySelector('#vs6-form-canvas') as HTMLElement | null;
  const formHeaderEl = formDesignerEl.querySelector('#vs6-form-header') as HTMLElement | null;
  const headerHintEl = formDesignerEl.querySelector('#vs6-form-header-hint') as HTMLElement | null;
  const marqueeEl = formDesignerEl.querySelector('#vs6-marquee-box') as HTMLElement | null;
  const snapVEl = formDesignerEl.querySelector('#vs6-snap-v') as HTMLElement | null;
  const snapHEl = formDesignerEl.querySelector('#vs6-snap-h') as HTMLElement | null;
  const hudEl = formDesignerEl.querySelector('#vs6-geom-hud') as HTMLElement | null;
  const usePointerEvents = typeof window !== 'undefined' && typeof window.PointerEvent === 'function';
  const moveEvtName = usePointerEvents ? 'pointermove' : 'mousemove';
  const upEvtName = usePointerEvents ? 'pointerup' : 'mouseup';

  const showHud = (text: string): void => {
    if (hudEl) { hudEl.textContent = text; hudEl.style.display = 'block'; }
  };
  const hideGuidesAndHud = (): void => {
    if (snapVEl) snapVEl.style.display = 'none';
    if (snapHEl) snapHEl.style.display = 'none';
    if (hudEl) hudEl.style.display = 'none';
  };
  const showSnapGuides = (guideX: number | null, guideY: number | null): void => {
    if (snapVEl) { snapVEl.style.display = guideX !== null ? 'block' : 'none'; if (guideX !== null) snapVEl.style.left = `${guideX}px`; }
    if (snapHEl) { snapHEl.style.display = guideY !== null ? 'block' : 'none'; if (guideY !== null) snapHEl.style.top = `${guideY}px`; }
  };
  const blurActiveFormInput = (): void => {
    if (typeof document === 'undefined') return;
    const act = document.activeElement as HTMLElement | null;
    if (act && (act.tagName === 'INPUT' || act.tagName === 'SELECT' || act.tagName === 'TEXTAREA') && typeof act.blur === 'function') act.blur();
  };
  const clearTapMemory = (): void => {
    if (!formDesignerEl.dataset) return;
    formDesignerEl.dataset.lastTapId = '';
    formDesignerEl.dataset.lastTapMs = '0';
  };
  const markDragFinished = (ctrlId: string = ''): void => {
    if (!formDesignerEl.dataset) return;
    formDesignerEl.dataset.lastDragCtrlId = ctrlId;
    formDesignerEl.dataset.lastDragEndMs = String(Date.now());
    formDesignerEl.dataset.justDraggedUntil = String(Date.now() + POST_DRAG_DBLCLICK_COOLDOWN_MS);
    clearTapMemory();
  };
  const isInPostDragCooldown = (ctrlId?: string): boolean => {
    if (Date.now() - Number(formDesignerEl.dataset?.lastDragEndMs || '0') >= POST_DRAG_DBLCLICK_COOLDOWN_MS) return false;
    const draggedId = formDesignerEl.dataset?.lastDragCtrlId || '';
    return !ctrlId || !draggedId || draggedId === ctrlId;
  };
  const triggerJumpOnce = (ctrl: VsFormControl): void => {
    if (isInPostDragCooldown(ctrl.id)) return;
    const now = Date.now();
    if (now - Number(formDesignerEl.dataset?.lastJumpMs || '0') < 300) return;
    if (formDesignerEl.dataset) formDesignerEl.dataset.lastJumpMs = String(now);
    clearTapMemory();
    onJumpToCode(ctrl);
  };
  const syncLivePropInputs = (ctrl: VsFormControl): void => {
    if (!propsContainer) return;
    const setVal = (sel: string, v: number) => {
      const inp = propsContainer.querySelector(sel) as HTMLInputElement | null;
      if (inp) inp.value = String(v);
    };
    setVal('.vs6-prop-x', ctrl.x);
    setVal('.vs6-prop-y', ctrl.y);
    setVal('.vs6-prop-w', ctrl.width);
    setVal('.vs6-prop-h', ctrl.height);
  };

  const bindResizeHandleEvents = (handleEl: HTMLElement): void => {
    const ctrlId = handleEl.getAttribute('data-ctrl-id') || '';
    const dir = (handleEl.getAttribute('data-ctrl-dir') || 'se') as ResizeDir;
    const ctrl = formModel.controls.find(c => c.id === ctrlId);
    if (!ctrl) return;
    handleEl.onclick = ev => { ev.stopPropagation(); ev.preventDefault(); };
    handleEl.ondblclick = ev => { ev.stopPropagation(); ev.preventDefault(); };
    const onResizeStart = (downEvt: MouseEvent): void => {
      if (downEvt.button !== 0) return;
      downEvt.stopPropagation();
      downEvt.preventDefault();
      blurActiveFormInput();
      clearTapMemory();
      const startX = downEvt.clientX;
      const startY = downEvt.clientY;
      const origX = ctrl.x;
      const origY = ctrl.y;
      const origW = ctrl.width;
      const origH = ctrl.height;
      const { innerW, innerH } = clampCanvasInnerSize(formModel);
      const ctrlBox = handleEl.closest('.vs6-form-ctrl') as HTMLElement | null;
      let resized = false;

      const onMove = (moveEvt: MouseEvent): void => {
        const dx = moveEvt.clientX - startX;
        const dy = moveEvt.clientY - startY;
        if (!resized && Math.hypot(dx, dy) < 2) return;
        if (!resized) { resized = true; onBeforeMutate?.(); }
        const free = Boolean(moveEvt.altKey);
        let nx = origX, ny = origY, nw = origW, nh = origH;
        if (dir.includes('e')) nw = Math.max(MIN_CTRL_W, Math.min(innerW - origX, snapToGrid(origW + dx, free)));
        if (dir.includes('s')) nh = Math.max(MIN_CTRL_H, Math.min(innerH - origY, snapToGrid(origH + dy, free)));
        if (dir.includes('w')) {
          const rightEdge = origX + origW;
          nx = Math.max(0, Math.min(rightEdge - MIN_CTRL_W, snapToGrid(origX + dx, free)));
          nw = rightEdge - nx;
        }
        if (dir.includes('n')) {
          const bottomEdge = origY + origH;
          ny = Math.max(0, Math.min(bottomEdge - MIN_CTRL_H, snapToGrid(origY + dy, free)));
          nh = bottomEdge - ny;
        }
        ctrl.x = nx; ctrl.y = ny; ctrl.width = nw; ctrl.height = nh;
        if (ctrlBox) {
          ctrlBox.style.left = `${nx}px`; ctrlBox.style.top = `${ny}px`;
          ctrlBox.style.width = `${nw}px`; ctrlBox.style.height = `${nh}px`;
        }
        syncLivePropInputs(ctrl);
        showHud(`${nw} × ${nh}`);
      };
      const onUp = (): void => {
        window.removeEventListener(moveEvtName, onMove);
        window.removeEventListener(upEvtName, onUp);
        hideGuidesAndHud();
        markDragFinished(ctrl.id);
        if (resized) onSyncSource();
      };
      window.addEventListener(moveEvtName, onMove);
      window.addEventListener(upEvtName, onUp);
    };
    if (usePointerEvents) handleEl.onpointerdown = onResizeStart;
    else handleEl.onmousedown = onResizeStart;
  };

  const applySelectionInPlace = (nextIds: string[], primaryId?: string): void => {
    if (formDesignerEl.dataset) formDesignerEl.dataset.canvasActive = '1';
    const prevKey = `${formModel.selectedControlId}|${getSelectedControlIds(formModel).join(',')}`;
    setFormSelection(formModel, nextIds, primaryId);
    const activeIds = getSelectedControlIds(formModel);
    const nextKey = `${formModel.selectedControlId}|${activeIds.join(',')}`;
    const activeSet = new Set(activeIds);
    if (formWinEl) {
      formWinEl.style.outline =
        activeIds.length === 0 ? `2px dashed ${VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE}` : 'none';
    }
    if (headerHintEl) {
      headerHintEl.textContent = activeIds.length > 1 ? `${activeIds.length} selected` : 'Dbl-click: Code';
    }
    formDesignerEl.querySelectorAll('.vs6-form-ctrl').forEach(node => {
      const box = node as HTMLElement;
      const cid = box.getAttribute('data-ctrl-id') || '';
      const c = formModel.controls.find(item => item.id === cid);
      if (!c) return;
      const sel = activeSet.has(cid);
      const isPrimary = sel && cid === formModel.selectedControlId;
      if (sel) box.setAttribute('data-selected', '1');
      else box.removeAttribute('data-selected');
      box.querySelectorAll('.vs6-ctrl-resize-handle').forEach(h => h.remove());
      box.style.border = '';
      box.style.borderTop = '';
      box.style.borderRight = '';
      box.style.borderBottom = '';
      box.style.borderLeft = '';
      for (const decl of resolveDesignerControlBorderCss(c.kind, sel, isPrimary).split(';')) {
        const colon = decl.indexOf(':');
        if (colon > 0) box.style.setProperty(decl.slice(0, colon).trim(), decl.slice(colon + 1).trim());
      }
      box.style.zIndex = String(c.kind === VsControlKind.Frame ? 0 : sel ? 5 : 2);
      if (sel && activeIds.length === 1 && typeof document !== 'undefined') {
        const tmp = document.createElement('div');
        tmp.innerHTML = renderDesignerControlHandlesHtml(c);
        while (tmp.firstChild) {
          const hNode = tmp.firstChild as HTMLElement;
          box.insertBefore(hNode, box.firstChild);
          bindResizeHandleEvents(hNode);
        }
      }
    });
    const selCtrl = formModel.controls.find(c => c.id === formModel.selectedControlId);
    if (objSelect) objSelect.value = selCtrl ? selCtrl.name : 'Form1';
    if (prevKey !== nextKey) onSelectionChanged();
  };

  // Rubber-band marquee drag on empty Form1 canvas + single-click Form1 select
  const onCanvasPressStart = (downEvt: MouseEvent): void => {
    if (downEvt.button !== 0 || !formCanvasEl) return;
    if ((downEvt.target as HTMLElement)?.closest('.vs6-form-ctrl')) return;
    blurActiveFormInput();
    clearTapMemory();
    const rect = formCanvasEl.getBoundingClientRect();
    const startX = downEvt.clientX - rect.left;
    const startY = downEvt.clientY - rect.top;
    const additive = Boolean(downEvt.shiftKey || downEvt.ctrlKey || downEvt.metaKey);
    const baseSel = additive ? getSelectedControlIds(formModel) : [];
    let didMarquee = false;

    const onMove = (moveEvt: MouseEvent): void => {
      const curX = Math.max(0, Math.min(rect.width, moveEvt.clientX - rect.left));
      const curY = Math.max(0, Math.min(rect.height, moveEvt.clientY - rect.top));
      if (!didMarquee && Math.hypot(curX - startX, curY - startY) < DRAG_THRESHOLD_PX) return;
      didMarquee = true;
      const rx = Math.min(startX, curX);
      const ry = Math.min(startY, curY);
      const rw = Math.abs(curX - startX);
      const rh = Math.abs(curY - startY);
      if (marqueeEl) {
        marqueeEl.style.display = 'block';
        marqueeEl.style.left = `${rx}px`;
        marqueeEl.style.top = `${ry}px`;
        marqueeEl.style.width = `${rw}px`;
        marqueeEl.style.height = `${rh}px`;
      }
      const hitIds = formModel.controls
        .filter(c => c.x < rx + rw && c.x + c.width > rx && c.y < ry + rh && c.y + c.height > ry)
        .map(c => c.id);
      const merged = additive ? [...baseSel, ...hitIds] : hitIds;
      applySelectionInPlace(merged);
      showHud(merged.length > 0 ? `${merged.length} selected` : 'Select controls');
    };
    const onUp = (): void => {
      window.removeEventListener(moveEvtName, onMove);
      window.removeEventListener(upEvtName, onUp);
      if (marqueeEl) marqueeEl.style.display = 'none';
      hideGuidesAndHud();
      if (didMarquee) {
        markDragFinished('__marquee__');
      } else if (!additive && !isInPostDragCooldown()) {
        applySelectionInPlace([]);
      }
    };
    window.addEventListener(moveEvtName, onMove);
    window.addEventListener(upEvtName, onUp);
  };

  if (formCanvasEl) {
    if (usePointerEvents) formCanvasEl.onpointerdown = onCanvasPressStart;
    else formCanvasEl.onmousedown = onCanvasPressStart;
    formCanvasEl.ondragover = ev => { ev.preventDefault(); };
    formCanvasEl.ondrop = ev => {
      ev.preventDefault();
      const rawTool = ev.dataTransfer?.getData('text/plain') || '';
      if (!rawTool || rawTool === VsControlKind.Pointer || !onDropToolboxControl) return;
      const rect = formCanvasEl.getBoundingClientRect();
      const dropX = snapToGrid(Math.max(4, ev.clientX - rect.left - 32), false);
      const dropY = snapToGrid(Math.max(4, ev.clientY - rect.top - 12), false);
      onDropToolboxControl(rawTool as VsControlKind, dropX, dropY);
    };
  }
  if (formHeaderEl) {
    formHeaderEl.onclick = () => {
      if (isInPostDragCooldown()) return;
      blurActiveFormInput();
      applySelectionInPlace([]);
    };
  }

  // Form1 E / S / SE resize handles
  formDesignerEl.querySelectorAll('[data-form-dir]').forEach(hEl => {
    const handle = hEl as HTMLElement;
    const dir = handle.getAttribute('data-form-dir') || 'se';
    const onFormResizeStart = (downEvt: MouseEvent): void => {
      if (downEvt.button !== 0) return;
      downEvt.stopPropagation();
      downEvt.preventDefault();
      blurActiveFormInput();
      clearTapMemory();
      onBeforeMutate?.();
      const startX = downEvt.clientX;
      const startY = downEvt.clientY;
      const origCW = formModel.canvasWidth || 316;
      const origCH = formModel.canvasHeight || 212;
      const onMove = (moveEvt: MouseEvent): void => {
        const dx = moveEvt.clientX - startX;
        const dy = moveEvt.clientY - startY;
        const free = Boolean(moveEvt.altKey);
        if (dir.includes('e')) {
          formModel.canvasWidth = Math.max(200, Math.min(640, snapToGrid(origCW + dx, free)));
          formModel.width = formModel.canvasWidth + 144;
          if (formWinEl) formWinEl.style.width = `${formModel.canvasWidth}px`;
        }
        if (dir.includes('s')) {
          formModel.canvasHeight = Math.max(140, Math.min(480, snapToGrid(origCH + dy, free)));
          formModel.height = formModel.canvasHeight + 168;
          if (formWinEl) formWinEl.style.height = `${formModel.canvasHeight}px`;
        }
        const hdrTitle = formDesignerEl.querySelector('#vs6-form-header-title span:last-child');
        if (hdrTitle) {
          hdrTitle.textContent = `${VS6_THEME_CONSTANTS.FORM_NAME} (${formModel.title} — ${formModel.width}x${formModel.height})`;
        }
        showHud(`Form: ${formModel.width} × ${formModel.height}`);
      };
      const onUp = (): void => {
        window.removeEventListener(moveEvtName, onMove);
        window.removeEventListener(upEvtName, onUp);
        hideGuidesAndHud();
        markDragFinished('__form__');
        onSyncSource();
      };
      window.addEventListener(moveEvtName, onMove);
      window.addEventListener(upEvtName, onUp);
    };
    if (usePointerEvents) handle.onpointerdown = onFormResizeStart;
    else handle.onmousedown = onFormResizeStart;
  });

  formDesignerEl.querySelectorAll('.vs6-ctrl-resize-handle').forEach(rh => {
    bindResizeHandleEvents(rh as HTMLElement);
  });

  // Control selection (single + Shift/Ctrl multi-select), group drag-move, and strict double-click/tap
  formDesignerEl.querySelectorAll('.vs6-form-ctrl').forEach(el => {
    const ctrlId = el.getAttribute('data-ctrl-id') || '';
    const ctrl = formModel.controls.find(c => c.id === ctrlId);
    if (!ctrl) return;
    const htmlEl = el as HTMLElement;

    htmlEl.onclick = e => { e.stopPropagation(); if (!e.shiftKey && !e.ctrlKey && !e.metaKey && formModel.selectedControlId !== ctrl.id) applySelectionInPlace([ctrl.id], ctrl.id); };
    htmlEl.ondblclick = e => {
      e.stopPropagation();
      e.preventDefault();
      if ((e.target as HTMLElement)?.closest('.vs6-ctrl-resize-handle')) return;
      if (e.shiftKey || e.ctrlKey || e.metaKey || isInPostDragCooldown(ctrl.id)) return;
      blurActiveFormInput();
      applySelectionInPlace([ctrl.id], ctrl.id);
      triggerJumpOnce(ctrl);
    };

    const onCtrlPressStart = (downEvt: MouseEvent): void => {
      if (downEvt.button !== 0) return;
      if ((downEvt.target as HTMLElement)?.closest('.vs6-ctrl-resize-handle')) return;
      downEvt.stopPropagation();
      downEvt.preventDefault();
      blurActiveFormInput();

      const toggleMod = Boolean(downEvt.shiftKey || downEvt.ctrlKey || downEvt.metaKey);
      const currentSel = getSelectedControlIds(formModel);
      if (toggleMod) {
        clearTapMemory();
        const nextIds = currentSel.includes(ctrl.id)
          ? currentSel.filter(id => id !== ctrl.id)
          : [...currentSel, ctrl.id];
        applySelectionInPlace(nextIds, nextIds.includes(ctrl.id) ? ctrl.id : nextIds[nextIds.length - 1]);
        return;
      }
      if (!currentSel.includes(ctrl.id)) {
        applySelectionInPlace([ctrl.id], ctrl.id);
      } else if (formModel.selectedControlId !== ctrl.id) {
        applySelectionInPlace(currentSel, ctrl.id);
      }

      const activeIds = getSelectedControlIds(formModel);
      const groupSet = new Set(activeIds);
      const groupEntries = activeIds
        .map(id => {
          const item = formModel.controls.find(c => c.id === id);
          const box = formDesignerEl.querySelector(`.vs6-form-ctrl[data-ctrl-id="${id}"]`) as HTMLElement | null;
          return item ? { ctrl: item, box, origX: item.x, origY: item.y } : null;
        })
        .filter((e): e is { ctrl: VsFormControl; box: HTMLElement | null; origX: number; origY: number } => Boolean(e));

      const startX = downEvt.clientX;
      const startY = downEvt.clientY;
      const origX = ctrl.x;
      const origY = ctrl.y;
      let didMove = false;
      const { innerW, innerH } = clampCanvasInnerSize(formModel);

      // Compute group bounding box clamping so multi-select stays in lockstep inside canvas
      const minGroupX = Math.min(...groupEntries.map(g => g.origX));
      const minGroupY = Math.min(...groupEntries.map(g => g.origY));
      const maxGroupRight = Math.max(...groupEntries.map(g => g.origX + g.ctrl.width));
      const maxGroupBottom = Math.max(...groupEntries.map(g => g.origY + g.ctrl.height));
      const minDx = -minGroupX;
      const maxDx = Math.max(0, innerW - maxGroupRight);
      const minDy = -minGroupY;
      const maxDy = Math.max(0, innerH - maxGroupBottom);

      const onMove = (moveEvt: MouseEvent): void => {
        const dx = moveEvt.clientX - startX;
        const dy = moveEvt.clientY - startY;
        if (!didMove && Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
        if (!didMove) {
          didMove = true;
          clearTapMemory();
          onBeforeMutate?.();
        }
        const snapped = computeMagneticSnap(
          formModel,
          ctrl,
          origX + dx,
          origY + dy,
          Boolean(moveEvt.altKey),
          groupSet
        );
        const effDx = Math.max(minDx, Math.min(maxDx, snapped.x - origX));
        const effDy = Math.max(minDy, Math.min(maxDy, snapped.y - origY));
        for (const g of groupEntries) {
          g.ctrl.x = g.origX + effDx;
          g.ctrl.y = g.origY + effDy;
          if (g.box) {
            g.box.style.left = `${g.ctrl.x}px`;
            g.box.style.top = `${g.ctrl.y}px`;
          }
        }
        if (groupEntries.length === 1) {
          syncLivePropInputs(ctrl);
          showHud(`X: ${ctrl.x}, Y: ${ctrl.y}`);
        } else {
          showHud(`${groupEntries.length} controls • Δ(${effDx >= 0 ? '+' : ''}${effDx}, ${effDy >= 0 ? '+' : ''}${effDy})`);
        }
        showSnapGuides(snapped.guideX, snapped.guideY);
      };

      const onUp = (upEvt: MouseEvent): void => {
        window.removeEventListener(moveEvtName, onMove);
        window.removeEventListener(upEvtName, onUp);
        hideGuidesAndHud();
        if (didMove) {
          markDragFinished(ctrl.id);
          onSyncSource();
          return;
        }
        if (groupEntries.length > 1) {
          applySelectionInPlace([ctrl.id], ctrl.id);
          return;
        }
        const now = Date.now();
        if (isInPostDragCooldown(ctrl.id)) { clearTapMemory(); return; }
        const prevId = formDesignerEl.dataset?.lastTapId || '';
        const prevMs = Number(formDesignerEl.dataset?.lastTapMs || '0');
        const prevX = Number(formDesignerEl.dataset?.lastTapX || '0');
        const prevY = Number(formDesignerEl.dataset?.lastTapY || '0');
        const tapDist = Math.hypot(upEvt.clientX - prevX, upEvt.clientY - prevY);
        if (prevId === ctrl.id && now - prevMs <= DOUBLE_TAP_WINDOW_MS && tapDist <= DOUBLE_TAP_MAX_DIST_PX) {
          triggerJumpOnce(ctrl);
        } else if (formDesignerEl.dataset) {
          formDesignerEl.dataset.lastTapId = ctrl.id;
          formDesignerEl.dataset.lastTapMs = String(now);
          formDesignerEl.dataset.lastTapX = String(upEvt.clientX);
          formDesignerEl.dataset.lastTapY = String(upEvt.clientY);
        }
      };

      window.addEventListener(moveEvtName, onMove);
      window.addEventListener(upEvtName, onUp);
    };

    if (usePointerEvents) htmlEl.onpointerdown = onCtrlPressStart;
    else htmlEl.onmousedown = onCtrlPressStart;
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
  persistForm: () => void;
}

export interface EditorDesignerController {
  renderFormSurface: (forceRebuild?: boolean) => void;
  bindPropertiesSheetControls: (forceRebuild?: boolean) => void;
  syncObjectSelectOptions: () => void;
  deleteSelectedControl: () => void;
  duplicateSelectedControls: () => void;
  selectControlAndFocusForm: (ctrlId: string) => void;
  handleDesignerKey: (e: KeyboardEvent) => boolean;
}

export function createEditorDesignerController(host: EditorDesignerHost): EditorDesignerController {
  const {
    body, textarea, formDesignerEl, propsContainer, objSelect, procSelect, logLines, posInfo, wm, formModel,
  } = host;

  interface FormSnapshot { readonly json: string; }
  const undoStack: FormSnapshot[] = [];
  const redoStack: FormSnapshot[] = [];
  const captureFormSnapshot = (): FormSnapshot => ({
    json: JSON.stringify({
      title: formModel.title, bgColor: formModel.bgColor, width: formModel.width, height: formModel.height,
      canvasWidth: formModel.canvasWidth, canvasHeight: formModel.canvasHeight,
      selectedControlId: formModel.selectedControlId, selectedControlIds: getSelectedControlIds(formModel),
      controls: formModel.controls, removedControlIds: formModel.removedControlIds || [],
    }),
  });
  const pushFormUndoSnapshot = (snap: FormSnapshot): void => {
    if (undoStack.length > 0 && undoStack[undoStack.length - 1].json === snap.json) return;
    undoStack.push(snap);
    if (undoStack.length > MAX_FORM_UNDO) undoStack.shift();
    redoStack.length = 0;
  };
  const pushFormUndo = (): void => {
    pushFormUndoSnapshot(captureFormSnapshot());
  };
  const restoreFormSnapshot = (snap: FormSnapshot): void => {
    const parsed = JSON.parse(snap.json) as Partial<VsFormModel>;
    Object.assign(formModel, parsed);
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    host.persistForm();
    renderFormSurface(true);
  };

  const syncObjectSelectOptions = (): void => {
    if (!objSelect) return;
    const curVal = objSelect.value;
    if (formModel.controls.length === 0) {
      const fnOpts: Array<{ name: string; line: number }> = [];
      const lines = (textarea.value || '').split('\n');
      for (let i = 0; i < lines.length && fnOpts.length < 120; i++) {
        const m = /^\s*(?:pub\s+)?cook\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(lines[i]);
        if (m) fnOpts.push({ name: m[1], line: i + 1 });
      }
      const sig = `fns:${fnOpts.map(f => `${f.name}@${f.line}`).join(',')}`;
      if (SELECT_LAST_NAMES_CACHE.get(objSelect) !== sig) {
        SELECT_LAST_NAMES_CACHE.set(objSelect, sig);
        const opts = fnOpts.map(f => `<option value="fn:${f.line}">${escapeHtmlFast(f.name)} (L${f.line})</option>`);
        opts.push('<option value="Form1">(Form1)</option>');
        objSelect.innerHTML = opts.join('');
      }
      return;
    }
    const selCtrl = formModel.controls.find(c => c.id === formModel.selectedControlId);
    const expectedNames = [...formModel.controls.map(c => c.name), 'Form1', selCtrl?.name || ''].join(',');
    if (SELECT_LAST_NAMES_CACHE.get(objSelect) !== expectedNames) {
      SELECT_LAST_NAMES_CACHE.set(objSelect, expectedNames);
      const opts = formModel.controls.map(
        c => `<option value="${escapeHtmlFast(c.name)}"${c.id === formModel.selectedControlId ? ' selected' : ''}>${escapeHtmlFast(c.name)}</option>`
      );
      opts.push(`<option value="Form1"${formModel.selectedControlId === 'Form1' ? ' selected' : ''}>(Form1)</option>`);
      objSelect.innerHTML = opts.join('');
    }
    if (selCtrl) objSelect.value = selCtrl.name;
    else if (curVal) objSelect.value = curVal;
  };

  const jumpToControlCodeBehind = (ctrl: VsFormControl, procSuffix?: string): void => {
    if (procSuffix) ctrl.hrHandlerName = `${ctrl.name}_${procSuffix}`;
    const res = ensureCodeBehindHandler(formModel, ctrl, textarea.value);
    textarea.value = res.updatedSource;
    host.persistForm();
    host.setCursorPosition(res.firstBodyLine, 3);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    bindPropertiesSheetControls(true);
    host.switchViewMode(VsViewMode.CodeBehind);
    if (posInfo) posInfo.textContent = `Ln ${res.firstBodyLine}, Col 3`;
    if (logLines) {
      logLines.innerHTML =
        `<div style="color:${VS6_THEME_CONSTANTS.INK_WARN};font-weight:bold;">&#9889; Linked ${escapeHtmlFast(ctrl.name)} (${escapeHtmlFast(ctrl.id)}) &#8594; ${escapeHtmlFast(ctrl.hrHandlerName)}() at Line ${res.handlerLine}</div>` +
        `<div style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};">Edit the HR-Lang handler directly or click the gutter on Line ${res.firstBodyLine} (F9) to set a breakpoint.</div>`;
    }
  };

  const nextUniqueSeq = (): number =>
    formModel.controls.reduce((acc, ctrl) => {
      const m = /(\d+)$/.exec(ctrl.name) || /(\d+)$/.exec(ctrl.id);
      const parsed = m ? parseInt(m[1], 10) : 0;
      return Math.max(acc, isNaN(parsed) ? 0 : parsed);
    }, formModel.controls.length) + 1;

  const addToolboxControl = (tool: VsControlKind, customX?: number, customY?: number): void => {
    pushFormUndo();
    const idx = nextUniqueSeq();
    const formBg = sanitizeDesignerColor(formModel.bgColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT);
    const prefixMap: Record<string, [string, string, string, string]> = {
      [VsControlKind.CommandButton]: [`Command${idx}`, `Action ${idx}`, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.Label]: [`Label${idx}`, `Label ${idx}`, formBg, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.TextBox]: [`Text${idx}`, `Input ${idx}`, VS6_THEME_CONSTANTS.BG_CONTROL_INPUT, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.CounterDisplay]: [`Counter${idx}`, '0', VS6_THEME_CONSTANTS.BG_CONTROL_INPUT, VS6_THEME_CONSTANTS.INK_ACCENT_BLUE],
      [VsControlKind.ProgressBar]: [`Progress${idx}`, '50%', VS6_THEME_CONSTANTS.BG_CONTROL_INPUT, VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE],
      [VsControlKind.CheckBox]: [`Check${idx}`, `Check ${idx}`, formBg, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.OptionButton]: [`Option${idx}`, `Option ${idx}`, formBg, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.ComboBox]: [`Combo${idx}`, 'Option 1, Option 2, Option 3', VS6_THEME_CONSTANTS.BG_CONTROL_INPUT, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.ListBox]: [`List${idx}`, 'Item 1, Item 2, Item 3', VS6_THEME_CONSTANTS.BG_CONTROL_INPUT, VS6_THEME_CONSTANTS.INK_PRIMARY],
      [VsControlKind.Frame]: [`Frame${idx}`, `Frame ${idx}`, formBg, VS6_THEME_CONSTANTS.INK_ACCENT_BLUE],
      [VsControlKind.PictureBox]: [`Picture${idx}`, `Picture ${idx}`, VS6_THEME_CONSTANTS.BG_CONTROL_INPUT, VS6_THEME_CONSTANTS.INK_MUTED],
      [VsControlKind.Timer]: [`Timer${idx}`, '1000', formBg, VS6_THEME_CONSTANTS.INK_PRIMARY],
    };
    const [cName, cCap, cBg, cFg] = prefixMap[tool] || [`Control${idx}`, `Field ${idx}`, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON, VS6_THEME_CONSTANTS.INK_PRIMARY];
    const isContainer = tool === VsControlKind.Frame || tool === VsControlKind.PictureBox || tool === VsControlKind.ListBox;
    const ctrlW = isContainer ? 120 : tool === VsControlKind.CounterDisplay ? 112 : tool === VsControlKind.Timer ? 104 : 88;
    const ctrlH = isContainer ? 56 : tool === VsControlKind.CounterDisplay ? 42 : 24;
    const autoSlot =
      typeof customX === 'number' && typeof customY === 'number'
        ? { x: customX, y: customY }
        : findNonOverlappingControlSlot(formModel, ctrlW, ctrlH);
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
      hrHandlerName: tool === VsControlKind.Timer ? `${cName}_Timer` : `${cName}_Click`,
    };
    formModel.controls.push(newCtrl);
    setFormSelection(formModel, [newCtrl.id], newCtrl.id);
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    if (formDesignerEl?.dataset) formDesignerEl.dataset.canvasActive = '1';
    host.persistForm();
    host.switchViewMode(VsViewMode.FormDesigner);
    renderFormSurface(true);
    if (logLines) {
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};">+ Added <b>${escapeHtmlFast(newCtrl.name)}</b> (${escapeHtmlFast(tool)}, id="${escapeHtmlFast(newCtrl.id)}") at (${newCtrl.x}, ${newCtrl.y}). Double-click to wire <b>${escapeHtmlFast(newCtrl.hrHandlerName)}()</b>.</div>`;
    }
    wm?.notify(`Added ${newCtrl.name} to form`, 'info', VS6_THEME_CONSTANTS.IDE_TITLE_BASE);
  };

  const duplicateSelectedControls = (): void => {
    const selIds = getSelectedControlIds(formModel);
    if (selIds.length === 0) return;
    pushFormUndo();
    const { innerW, innerH } = clampCanvasInnerSize(formModel);
    let seq = nextUniqueSeq();
    const createdIds: string[] = [];
    for (const id of selIds) {
      const orig = formModel.controls.find(c => c.id === id);
      if (!orig) continue;
      const baseName = orig.name.replace(/\d+$/, '') || 'Control';
      const newName = `${baseName}${seq}`;
      const newId = `ctrl-${orig.kind}-${seq}`;
      seq++;
      const clone: VsFormControl = {
        ...orig,
        id: newId,
        name: newName,
        x: Math.min(Math.max(0, innerW - orig.width), orig.x + 12),
        y: Math.min(Math.max(0, innerH - orig.height), orig.y + 12),
        hrHandlerName: orig.kind === VsControlKind.Timer ? `${newName}_Timer` : `${newName}_Click`,
      };
      formModel.controls.push(clone);
      createdIds.push(clone.id);
    }
    if (createdIds.length === 0) return;
    setFormSelection(formModel, createdIds, createdIds[createdIds.length - 1]);
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    host.persistForm();
    renderFormSurface(true);
    if (logLines) {
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};">+ Duplicated ${createdIds.length} control${createdIds.length > 1 ? 's' : ''}.</div>`;
    }
  };

  const deleteSelectedControl = (): void => {
    const selIds = getSelectedControlIds(formModel);
    if (selIds.length === 0) return;
    pushFormUndo();
    const removedIds = formModel.removedControlIds || (formModel.removedControlIds = []);
    const removedNames: string[] = [];
    const removeSet = new Set(selIds);
    formModel.controls = formModel.controls.filter(c => {
      if (!removeSet.has(c.id)) return true;
      removedNames.push(c.name);
      if (!removedIds.includes(c.id)) removedIds.push(c.id);
      return false;
    });
    const nextSel = formModel.controls[0]?.id;
    setFormSelection(formModel, nextSel ? [nextSel] : []);
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    if (formDesignerEl?.dataset) formDesignerEl.dataset.canvasActive = '1';
    host.persistForm();
    if (host.getViewMode() === VsViewMode.FormDesigner) renderFormSurface(true);
    else {
      bindPropertiesSheetControls(true);
      syncObjectSelectOptions();
      host.syncSyntaxView();
    }
    if (logLines) {
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_ERROR};">&#10005; Removed ${removedNames.length} control${removedNames.length > 1 ? 's' : ''}: <b>${escapeHtmlFast(removedNames.join(', '))}</b>.</div>`;
    }
    wm?.notify(`Removed ${removedNames.length > 1 ? `${removedNames.length} controls` : removedNames[0]}`, 'info', VS6_THEME_CONSTANTS.IDE_TITLE_BASE);
  };

  const selectControlAndFocusForm = (ctrlId: string): void => {
    const found = formModel.controls.find(c => c.id === ctrlId || c.name === ctrlId);
    if (found) setFormSelection(formModel, [found.id], found.id);
    else setFormSelection(formModel, []);
    host.switchViewMode(VsViewMode.FormDesigner);
    renderFormSurface(true);
    if (formDesignerEl?.dataset) formDesignerEl.dataset.canvasActive = '1';
  };

  const handleDesignerKey = (e: KeyboardEvent): boolean => {
    const mod = e.ctrlKey || e.metaKey;
    const keyLow = e.key.toLowerCase();
    if (mod && keyLow === 'z' && !e.shiftKey) {
      e.preventDefault();
      const prev = undoStack.pop();
      if (prev) { redoStack.push(captureFormSnapshot()); restoreFormSnapshot(prev); }
      return true;
    }
    if (mod && (keyLow === 'y' || (keyLow === 'z' && e.shiftKey))) {
      e.preventDefault();
      const next = redoStack.pop();
      if (next) { undoStack.push(captureFormSnapshot()); restoreFormSnapshot(next); }
      return true;
    }
    if (mod && keyLow === 'a') {
      e.preventDefault();
      if (formModel.controls.length > 0) {
        setFormSelection(formModel, formModel.controls.map(c => c.id), formModel.controls[0].id);
        renderFormSurface(true);
      }
      return true;
    }
    if (mod && keyLow === 'd') {
      if (getSelectedControlIds(formModel).length > 0) {
        e.preventDefault();
        duplicateSelectedControls();
        return true;
      }
      return false;
    }
    const selIds = getSelectedControlIds(formModel);
    if (e.key === 'Escape') {
      if (selIds.length > 0) {
        e.preventDefault();
        setFormSelection(formModel, []);
        renderFormSurface(true);
        return true;
      }
      return false;
    }
    if (selIds.length === 0) return false;
    const selCtrls = selIds
      .map(id => formModel.controls.find(c => c.id === id))
      .filter((c): c is VsFormControl => Boolean(c));
    if (selCtrls.length === 0) return false;

    if (e.key === 'Delete' || e.key === 'Backspace') {
      e.preventDefault();
      deleteSelectedControl();
      return true;
    }
    if (e.key === 'Enter' && !mod && selCtrls.length === 1) {
      e.preventDefault();
      jumpToControlCodeBehind(selCtrls[0]);
      return true;
    }
    if (
      (e.key === 'ArrowLeft' || e.key === 'ArrowRight' || e.key === 'ArrowUp' || e.key === 'ArrowDown') &&
      formDesignerEl?.dataset?.canvasActive === '1'
    ) {
      e.preventDefault();
      const preSnap = captureFormSnapshot();
      const step = e.shiftKey ? 1 : GRID_SNAP_PX;
      const { innerW, innerH } = clampCanvasInnerSize(formModel);
      let mutated = false;
      if (mod) {
        for (const ctrl of selCtrls) {
          const oldW = ctrl.width;
          const oldH = ctrl.height;
          if (e.key === 'ArrowLeft') ctrl.width = Math.max(MIN_CTRL_W, ctrl.width - step);
          if (e.key === 'ArrowRight') ctrl.width = Math.min(innerW - ctrl.x, ctrl.width + step);
          if (e.key === 'ArrowUp') ctrl.height = Math.max(MIN_CTRL_H, ctrl.height - step);
          if (e.key === 'ArrowDown') ctrl.height = Math.min(innerH - ctrl.y, ctrl.height + step);
          if (ctrl.width !== oldW || ctrl.height !== oldH) mutated = true;
        }
      } else {
        const minGroupX = Math.min(...selCtrls.map(c => c.x));
        const minGroupY = Math.min(...selCtrls.map(c => c.y));
        const maxGroupRight = Math.max(...selCtrls.map(c => c.x + c.width));
        const maxGroupBottom = Math.max(...selCtrls.map(c => c.y + c.height));
        const rawDx = e.key === 'ArrowLeft' ? -step : e.key === 'ArrowRight' ? step : 0;
        const rawDy = e.key === 'ArrowUp' ? -step : e.key === 'ArrowDown' ? step : 0;
        const dx = Math.max(-minGroupX, Math.min(Math.max(0, innerW - maxGroupRight), rawDx));
        const dy = Math.max(-minGroupY, Math.min(Math.max(0, innerH - maxGroupBottom), rawDy));
        if (dx !== 0 || dy !== 0) {
          mutated = true;
          for (const ctrl of selCtrls) {
            ctrl.x += dx;
            ctrl.y += dy;
          }
        }
      }
      if (!mutated) return true;
      pushFormUndoSnapshot(preSnap);
      for (const ctrl of selCtrls) {
        const ctrlEl = formDesignerEl?.querySelector(`.vs6-form-ctrl[data-ctrl-id="${ctrl.id}"]`) as HTMLElement | null;
        if (ctrlEl) {
          ctrlEl.style.left = `${ctrl.x}px`; ctrlEl.style.top = `${ctrl.y}px`;
          ctrlEl.style.width = `${ctrl.width}px`; ctrlEl.style.height = `${ctrl.height}px`;
        }
      }
      textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
      if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
      host.persistForm();
      bindPropertiesSheetControls(true);
      return true;
    }
    return false;
  };

  const bindPropertiesSheetControls = (forceRebuild: boolean = true): void => {
    if (!propsContainer) return;
    if (forceRebuild || !propsContainer.querySelector('.vs6-prop-input')) {
      propsContainer.innerHTML = renderVs6PropertiesHtml(
        formModel,
        textarea.value,
        host.getViewMode() === VsViewMode.CodeBehind
      );
      hydrateServoToolIcons(propsContainer, '.vs6-prop-jump-code', '#ece9d8');
    }
    const jumpBtn = propsContainer.querySelector('.vs6-prop-jump-code') as HTMLElement | null;
    if (jumpBtn) {
      jumpBtn.onclick = () => {
        const ctrl = formModel.controls.find(c => c.id === formModel.selectedControlId) || formModel.controls[0];
        if (jumpBtn.getAttribute('data-jump-mode') === 'form' && ctrl) selectControlAndFocusForm(ctrl.id);
        else if (ctrl) jumpToControlCodeBehind(ctrl);
        else host.switchViewMode(VsViewMode.CodeBehind);
      };
    }
    const delBtn = propsContainer.querySelector('#vs6-prop-delete-ctrl') as HTMLElement | null;
    if (delBtn) delBtn.onclick = () => deleteSelectedControl();
    const dupBtn = propsContainer.querySelector('#vs6-prop-dup-ctrl') as HTMLElement | null;
    if (dupBtn) dupBtn.onclick = () => duplicateSelectedControls();

    propsContainer.querySelectorAll('.vs6-align-btn').forEach(btn => {
      (btn as HTMLElement).onclick = () => {
        const op = (btn as HTMLElement).getAttribute('data-align') as FormAlignOp;
        const preSnap = captureFormSnapshot();
        if (applyMultiControlAlignment(formModel, op)) {
          pushFormUndoSnapshot(preSnap);
          textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
          if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
          host.persistForm();
          renderFormSurface(true);
        }
      };
    });

    propsContainer.querySelectorAll('.vs6-prop-input').forEach(inp => {
      const inputEl = inp as HTMLInputElement;
      let focusSnap: FormSnapshot | null = null;
      let pushedForFocus = false;
      inputEl.onfocus = () => {
        focusSnap = captureFormSnapshot();
        pushedForFocus = false;
      };
      inputEl.oninput = () => {
        if (!pushedForFocus) {
          pushFormUndoSnapshot(focusSnap ?? captureFormSnapshot());
          pushedForFocus = true;
        }
        const prop = inputEl.getAttribute('data-prop');
        const formWinEl = formDesignerEl?.querySelector('#vs6-form-window') as HTMLElement | null;
        const formCanvasEl = formDesignerEl?.querySelector('#vs6-form-canvas') as HTMLElement | null;
        const hdrTitle = formDesignerEl?.querySelector('#vs6-form-header-title span:last-child');
        const selIds = getSelectedControlIds(formModel);

        if (prop === 'formTitle') {
          formModel.title = inputEl.value;
          if (hdrTitle) hdrTitle.textContent = `${VS6_THEME_CONSTANTS.FORM_NAME} (${formModel.title} — ${formModel.width}x${formModel.height})`;
        } else if (prop === 'formBg') {
          formModel.bgColor = inputEl.value;
          if (formCanvasEl) applySolidSurface(formCanvasEl, sanitizeDesignerColor(formModel.bgColor, VS6_THEME_CONSTANTS.BG_FORM_DEFAULT));
        } else if (prop === 'formWidth') {
          const nw = Math.max(240, Math.min(960, parseInt(inputEl.value, 10) || 420));
          formModel.width = nw; formModel.canvasWidth = Math.max(200, nw - 144);
          if (formWinEl) formWinEl.style.width = `${formModel.canvasWidth}px`;
          if (hdrTitle) hdrTitle.textContent = `${VS6_THEME_CONSTANTS.FORM_NAME} (${formModel.title} — ${formModel.width}x${formModel.height})`;
        } else if (prop === 'formHeight') {
          const nh = Math.max(180, Math.min(720, parseInt(inputEl.value, 10) || 300));
          formModel.height = nh; formModel.canvasHeight = Math.max(140, nh - 168);
          if (formWinEl) formWinEl.style.height = `${formModel.canvasHeight}px`;
          if (hdrTitle) hdrTitle.textContent = `${VS6_THEME_CONSTANTS.FORM_NAME} (${formModel.title} — ${formModel.width}x${formModel.height})`;
        } else {
          const propRes = applyDesignerControlPropertyEdit({
            prop: prop || '',
            value: inputEl.value,
            selIds,
            formModel,
            formDesignerEl,
            textarea,
            minCtrlW: MIN_CTRL_W,
            minCtrlH: MIN_CTRL_H,
            sanitizeColor: sanitizeDesignerColor,
            setSelection: setFormSelection,
            syncObjectSelectOptions,
          });
          if (!propRes.handled) return;
          if (propRes.needsSurfaceSync && formDesignerEl) {
            formDesignerEl.innerHTML = renderVs6FormDesignerHtml(formModel, textarea.value);
            rebindDesignerCanvasOnly();
          }
        }
        textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
        if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
        host.persistForm();
        if (host.getViewMode() === VsViewMode.CodeBehind) host.syncSyntaxView();
      };
    });
  };

  const rebindDesignerCanvasOnly = (): void => {
    if (!formDesignerEl) return;
    bindVs6FormDesignerInteractions(
      formDesignerEl, formModel, propsContainer, objSelect,
      () => {
        textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
        if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
        host.persistForm();
        bindPropertiesSheetControls(true);
      },
      () => { bindPropertiesSheetControls(true); syncObjectSelectOptions(); },
      jumpToControlCodeBehind,
      (tool, dx, dy) => addToolboxControl(tool, dx, dy),
      pushFormUndo
    );
  };

  const renderFormSurface = (forceRebuild: boolean = true): void => {
    if (!formDesignerEl) return;
    if (forceRebuild || !formDesignerEl.querySelector('#vs6-form-window')) {
      formDesignerEl.innerHTML = renderVs6FormDesignerHtml(formModel, textarea.value);
      bindPropertiesSheetControls(true);
      syncObjectSelectOptions();
    } else {
      bindPropertiesSheetControls(false);
    }
    rebindDesignerCanvasOnly();
  };

  body.querySelectorAll('.vs6-tool-btn').forEach(btn => {
    const btnEl = btn as HTMLElement;
    const tool = (btnEl.getAttribute('data-tool') || 'pointer') as VsControlKind;
    if (tool !== VsControlKind.Pointer) {
      btnEl.setAttribute('draggable', 'true');
      btnEl.ondragstart = ev => { ev.dataTransfer?.setData('text/plain', tool); };
    }
    btnEl.onclick = () => {
      body.querySelectorAll('.vs6-tool-btn').forEach(b => {
        const nextBg = b === btnEl ? '#ffffff' : '#d4d0c8';
        applySolidSurface(b as HTMLElement, nextBg);
        refreshServoToolIconBg(b as HTMLElement, nextBg);
      });
      if (tool === VsControlKind.Pointer) { host.switchViewMode(VsViewMode.FormDesigner); return; }
      addToolboxControl(tool);
    };
  });

  if (objSelect) {
    objSelect.onchange = () => {
      const name = objSelect.value;
      if (name.startsWith('fn:')) {
        const ln = parseInt(name.slice(3), 10) || 1;
        host.setCursorPosition(Math.max(1, ln), 1);
        host.switchViewMode(VsViewMode.CodeBehind);
        return;
      }
      const proc = procSelect?.value || 'Click';
      if (name === 'Form1') {
        const fakeCtrl: VsFormControl = {
          id: 'vs6-form-canvas', name: 'Form1', kind: VsControlKind.Label, caption: formModel.title,
          x: 0, y: 0, width: formModel.width, height: formModel.height,
          bgColor: formModel.bgColor, fgColor: '#ffffff', hrHandlerName: `Form1_${proc}`,
        };
        jumpToControlCodeBehind(fakeCtrl, proc);
        return;
      }
      const ctrl = formModel.controls.find(c => c.name === name);
      if (ctrl) {
        setFormSelection(formModel, [ctrl.id], ctrl.id);
        jumpToControlCodeBehind(ctrl, proc);
      }
    };
  }
  if (procSelect) {
    procSelect.onchange = () => {
      const proc = procSelect?.value || 'Click';
      const ctrl = formModel.controls.find(c => c.id === formModel.selectedControlId) || formModel.controls[0];
      if (ctrl) jumpToControlCodeBehind(ctrl, proc);
    };
  }

  return {
    renderFormSurface,
    bindPropertiesSheetControls,
    syncObjectSelectOptions,
    deleteSelectedControl,
    duplicateSelectedControls,
    selectControlAndFocusForm,
    handleDesignerKey,
  };
}
