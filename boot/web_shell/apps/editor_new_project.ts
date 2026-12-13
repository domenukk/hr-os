/**
 * HR-Code 6.0 IDE — Clean New Project Dialog
 * ==========================================
 * Lets users create a genuinely clean Blank Form App, standalone HR-Lang Script,
 * or Custom HTML/CSS + HR-Lang App with deterministic naming and zero boilerplate.
 */

import {
  HR_DEBUG_ENGINE,
  VS6_SVG_ICONS,
  VS6_THEME_CONSTANTS,
  VsControlKind,
  VsDebugState,
  VsFormControl,
  VsFormModel,
  VsViewMode,
  renameControlReferencesInHrSource,
} from '../core/hr_debugger';
import {
  HrNewProjectKind,
  NewHrProjectScaffold,
  createNewHrProjectScaffold,
  isUiFormFilePath,
  pickDeterministicProjectSlug,
  resolveActiveFormPath,
} from '../core/hr_form_file';
import { HrAppInstaller, HrAppPackage, HrCompiler } from '../core/hr_sdk';
import { HrOutlineInfo, escapeHtmlFast, renderRawSyntaxBackdropHtml } from '../core/hr_syntax';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { applySolidSurface, isStandardRgbBrowser, solidifyDomSurfaces } from '../core/surface';
import { AppId, WindowManagerInterface } from '../core/types';
import { refreshServoToolIconBg } from '../ui/vs6_icons';
import { VFS_INSTANCE } from '../core/vfs';
import { EditorCursor2DController } from './editor_chrome';

interface ProjectKindChoice {
  readonly kind: HrNewProjectKind;
  readonly title: string;
  readonly subtitle: string;
  readonly iconHtml: string;
}

const PROJECT_KIND_CHOICES: readonly ProjectKindChoice[] = [
  {
    kind: HrNewProjectKind.BlankForm,
    title: 'Blank Form App (.frm + .hr)',
    subtitle: 'Empty Visual Form canvas — drag any controls and wire your own HR-Lang.',
    iconHtml: VS6_SVG_ICONS.viewForm,
  },
  {
    kind: HrNewProjectKind.BlankScript,
    title: 'Plain HR-Lang Script (.hr)',
    subtitle: 'Standalone HR-Lang program (cook main) with zero app/UI boilerplate.',
    iconHtml: VS6_SVG_ICONS.viewCode,
  },
  {
    kind: HrNewProjectKind.CustomWebApp,
    title: 'Custom HTML / CSS + HR App (.hr)',
    subtitle: 'Full freedom to write your own HTML, CSS, script, and HR-Lang WASM functions.',
    iconHtml: VS6_SVG_ICONS.webGlobe,
  },
];

export interface NewProjectDialogOptions {
  readonly body: HTMLElement;
  readonly ideBrand: string;
  readonly onCreate: (scaffold: NewHrProjectScaffold) => void;
}

export function openNewProjectDialog(opts: NewProjectDialogOptions): void {
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
    opts.onCreate(createNewHrProjectScaffold(opts.ideBrand, { kind: HrNewProjectKind.BlankForm }));
    return;
  }
  opts.body.querySelector('#ed-new-project-dialog')?.remove();
  const container = (opts.body.querySelector('.editor-container') as HTMLElement | null) || opts.body;
  const readFile = (p: string) => (typeof VFS_INSTANCE !== 'undefined' ? VFS_INSTANCE.readFile(p) : null);

  let selectedKind: HrNewProjectKind = HrNewProjectKind.BlankForm;
  let userEditedName = false;
  const initialSlug = pickDeterministicProjectSlug(selectedKind, readFile);

  const dialog = document.createElement('div');
  dialog.id = 'ed-new-project-dialog';
  dialog.style.cssText =
    'position:absolute;left:50%;top:44px;transform:translateX(-50%);width:388px;max-width:calc(100% - 20px);' +
    'background-color:#ece9d8;border:2px solid #0054e3;z-index:125;display:flex;flex-direction:column;' +
    'font-family:DejaVu Sans,sans-serif;font-size:10.5px;color:#000000;box-sizing:border-box;';
  applySolidSurface(dialog, '#ece9d8');

  const choicesHtml = PROJECT_KIND_CHOICES.map(choice => {
    const isSel = choice.kind === selectedKind;
    const bg = isSel ? '#eef4fc' : '#ffffff';
    const border = isSel ? '#0054e3' : '#aca899';
    return (
      `<div class="ed-new-kind-row" data-project-kind="${choice.kind}" ` +
      `style="display:flex;align-items:flex-start;gap:8px;padding:7px 8px;background-color:${bg};border:1px solid ${border};cursor:pointer;box-sizing:border-box;">` +
      `<span style="margin-top:1px;flex-shrink:0;">${choice.iconHtml}</span>` +
      `<div style="display:flex;flex-direction:column;gap:2px;min-width:0;">` +
      `<span style="font-weight:bold;color:#003c74;font-size:10.5px;">${escapeHtmlFast(choice.title)}</span>` +
      `<span style="font-size:9.5px;color:#475569;line-height:1.3;">${escapeHtmlFast(choice.subtitle)}</span>` +
      `</div></div>`
    );
  }).join('');

  dialog.innerHTML =
    `<div style="background-color:#0054e3;color:#ffffff;font-weight:bold;padding:4px 8px;display:flex;justify-content:space-between;align-items:center;">` +
    `<span>New HR-Lang Project</span>` +
    `<button id="ed-new-dlg-close" type="button" title="Close" aria-label="Close" style="display:inline-flex;align-items:center;justify-content:center;background-color:#e04328;color:#ffffff;border:1px solid #ffffff;width:17px;height:16px;padding:0;cursor:pointer;">${VS6_SVG_ICONS.closeXWhite}</button>` +
    `</div>` +
    `<div style="padding:8px;display:flex;flex-direction:column;gap:7px;">` +
    `<div style="display:flex;flex-direction:column;gap:3px;">` +
    `<label for="ed-new-proj-name" style="font-size:10px;font-weight:bold;color:#334155;">Project Name</label>` +
    `<input id="ed-new-proj-name" type="text" value="${escapeHtmlFast(initialSlug)}" placeholder="e.g. todo_list or hello" style="width:100%;box-sizing:border-box;background-color:#ffffff;color:#000000;border:1px solid #7f9db9;font-family:DejaVu Sans Mono,monospace;font-size:10.5px;padding:3px 6px;outline:none;" />` +
    `</div>` +
    `<div style="display:flex;flex-direction:column;gap:5px;">` +
    `<span style="font-size:10px;font-weight:bold;color:#334155;">Starter Type</span>` +
    choicesHtml +
    `</div>` +
    `<div style="display:flex;justify-content:flex-end;gap:6px;padding-top:4px;border-top:1px solid #aca899;">` +
    `<button id="ed-new-dlg-cancel" type="button" style="background-color:#d4d0c8;color:#000000;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #808080;border-bottom:1px solid #808080;font-size:10px;padding:3px 10px;cursor:pointer;">Cancel</button>` +
    `<button id="ed-new-dlg-create" type="button" style="background-color:#0054e3;color:#ffffff;border:1px solid #003c74;font-size:10px;font-weight:bold;padding:3px 12px;cursor:pointer;">Create Project</button>` +
    `</div></div>`;

  const nameInput = dialog.querySelector('#ed-new-proj-name') as HTMLInputElement | null;
  const closeBtn = dialog.querySelector('#ed-new-dlg-close') as HTMLElement | null;
  const cancelBtn = dialog.querySelector('#ed-new-dlg-cancel') as HTMLElement | null;
  const createBtn = dialog.querySelector('#ed-new-dlg-create') as HTMLElement | null;

  const updateKindSelection = (nextKind: HrNewProjectKind): void => {
    selectedKind = nextKind;
    dialog.querySelectorAll('.ed-new-kind-row').forEach(row => {
      const rowEl = row as HTMLElement;
      const isSel = rowEl.getAttribute('data-project-kind') === selectedKind;
      applySolidSurface(rowEl, isSel ? '#eef4fc' : '#ffffff');
      rowEl.style.borderColor = isSel ? '#0054e3' : '#aca899';
    });
    if (nameInput && !userEditedName) {
      nameInput.value = pickDeterministicProjectSlug(selectedKind, readFile);
    }
  };

  const closeDialog = (): void => {
    if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
      document.removeEventListener('keydown', onDialogEsc, true);
    }
    dialog.remove();
  };
  const onDialogEsc = (ev: KeyboardEvent): void => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      closeDialog();
    }
  };
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('keydown', onDialogEsc, true);
  }

  const submit = (): void => {
    const chosenName = (nameInput?.value || '').trim();
    const scaffold = createNewHrProjectScaffold(opts.ideBrand, {
      kind: selectedKind,
      projectName: chosenName || undefined,
      readFile,
    });
    closeDialog();
    opts.onCreate(scaffold);
  };

  dialog.querySelectorAll('.ed-new-kind-row').forEach(row => {
    const rowEl = row as HTMLElement;
    rowEl.onclick = () => {
      const k = rowEl.getAttribute('data-project-kind') as HrNewProjectKind | null;
      if (k) updateKindSelection(k);
    };
    rowEl.ondblclick = () => {
      const k = rowEl.getAttribute('data-project-kind') as HrNewProjectKind | null;
      if (k) updateKindSelection(k);
      submit();
    };
  });

  if (nameInput) {
    nameInput.oninput = () => {
      userEditedName = nameInput.value.trim().length > 0;
    };
    nameInput.onkeydown = (ev: KeyboardEvent) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        submit();
      } else if (ev.key === 'Escape') {
        ev.preventDefault();
        closeDialog();
      }
    };
  }
  if (closeBtn) closeBtn.onclick = closeDialog;
  if (cancelBtn) cancelBtn.onclick = closeDialog;
  if (createBtn) createBtn.onclick = submit;

  container.appendChild(dialog);
  solidifyDomSurfaces(dialog);
  if (
    nameInput &&
    typeof isStandardRgbBrowser === 'function' &&
    isStandardRgbBrowser() &&
    typeof nameInput.focus === 'function'
  ) {
    nameInput.focus();
    if (typeof nameInput.select === 'function') nameInput.select();
  }
}

export function writeNewProjectScaffoldToVfs(proj: NewHrProjectScaffold): void {
  const hrFs = typeof window !== 'undefined' ? window.hrOs?.fs : undefined;
  if (proj.frmPath && proj.frmContent) {
    if (hrFs && typeof hrFs.writeFile === 'function') hrFs.writeFile(proj.frmPath, proj.frmContent);
    EXFAT_SERVICE.writeFile(proj.frmPath, proj.frmContent);
    VFS_INSTANCE.writeFile(proj.frmPath, proj.frmContent);
  }
  if (hrFs && typeof hrFs.writeFile === 'function') hrFs.writeFile(proj.hrPath, proj.hrContent);
  EXFAT_SERVICE.writeFile(proj.hrPath, proj.hrContent);
  VFS_INSTANCE.writeFile(proj.hrPath, proj.hrContent);
}

export interface EditorCompileRunContext {
  readonly textarea: HTMLTextAreaElement;
  readonly cursor: EditorCursor2DController;
  readonly diagnosticsMap: Map<number, string>;
  readonly logLines: HTMLElement;
  readonly tabLogs: HTMLElement | null;
  readonly wm?: WindowManagerInterface;
  readonly ideBrand: string;
  readonly persistForm: () => void;
  readonly setConsoleTabActive: (el: HTMLElement | null) => void;
  readonly switchViewMode: (mode: VsViewMode) => void;
  readonly syncSyntaxView: () => void;
  readonly formatLogsHtml: (logs: string[]) => string;
  readonly persistPackage: (pkg: HrAppPackage, src: string) => { exfatAppPath: string; appsPath: string; byteLen: number };
  readonly setLastCompiledPkg: (pkg: HrAppPackage) => void;
}

export function runEditorCompilationPipeline(
  ctx: EditorCompileRunContext,
  andDeploy: boolean,
  andRun: boolean
): void {
  ctx.persistForm();
  if (typeof window !== 'undefined') window.__vs6_active_source = ctx.textarea.value;
  ctx.setConsoleTabActive(ctx.tabLogs);
  const res = HrCompiler.compile(ctx.textarea.value);
  ctx.diagnosticsMap.clear();
  if (!res.success && Array.isArray(res.diagnostics)) {
    for (const diag of res.diagnostics) {
      if (diag.line >= 1 && !ctx.diagnosticsMap.has(diag.line)) {
        ctx.diagnosticsMap.set(diag.line, `[${diag.stage}] ${diag.message}`);
      }
    }
    if (res.diagnostics.length > 0) {
      ctx.cursor.line = Math.max(1, res.diagnostics[0].line);
      ctx.cursor.col = Math.max(1, res.diagnostics[0].col);
      ctx.switchViewMode(VsViewMode.CodeBehind);
    }
  } else {
    ctx.syncSyntaxView();
  }

  let logHtml = ctx.formatLogsHtml(res.logs);
  if (res.success && res.package) {
    ctx.setLastCompiledPkg(res.package);
    const saved = ctx.persistPackage(res.package, ctx.textarea.value);
    logHtml += `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};">&#10003; Synced bundle to ExFAT: ${escapeHtmlFast(saved.exfatAppPath)} &amp; ${escapeHtmlFast(saved.appsPath)} (${saved.byteLen} B)</div>`;
  }
  ctx.logLines.innerHTML = logHtml;

  if (res.success && res.package && ctx.wm) {
    if (andDeploy) {
      ctx.logLines.innerHTML += `<div style="color:${VS6_THEME_CONSTANTS.INK_WARN};font-weight:bold;margin-top:3px;">&#9654; Mounting ${escapeHtmlFast(res.package.manifest.name)} onto Desktop &amp; Start Menu...</div>`;
      const installed = HrAppInstaller.installAndLaunch(res.package, ctx.wm, true);
      ctx.logLines.innerHTML += `<div style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">&#10003; Installed and launched ${escapeHtmlFast(installed.name)}.</div>`;
      ctx.wm.notify(`Deployed ${installed.name} to ExFAT, Desktop & Dock!`, 'success', ctx.ideBrand);
    } else if (andRun) {
      ctx.logLines.innerHTML += `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};font-weight:bold;margin-top:3px;">&#9654; Launching ${escapeHtmlFast(res.package.manifest.name)}...</div>`;
      const launched = HrAppInstaller.installAndLaunch(res.package, ctx.wm, true);
      ctx.wm.notify(`Running ${launched.name}`, 'info', ctx.ideBrand);
    } else {
      ctx.wm.notify('Compilation successful! Exported .hrapp to ExFAT.', 'success', ctx.ideBrand);
    }
  } else if (!res.success && ctx.wm) {
    ctx.wm.notify('Compilation failed with errors', 'error', ctx.ideBrand);
  }

  if (res.success) {
    ctx.logLines.scrollTop = ctx.logLines.scrollHeight;
  } else {
    const firstErrEl = ctx.logLines.querySelector('.ed-log-error-line') as HTMLElement | null;
    ctx.logLines.scrollTop = firstErrEl ? firstErrEl.offsetTop || 0 : 0;
  }
}

export function updateEditorProjectTreeLabels(opts: {
  body: HTMLElement;
  currentFilePath: string;
  sourceCode: string;
  formModel: VsFormModel;
  viewFormBtn: HTMLElement | null;
  viewCodeBtn: HTMLElement | null;
  templateSelect?: HTMLSelectElement | null;
  outlineBadge?: HTMLElement | null;
  statusCharCount?: HTMLElement | null;
  diagnosticsCount?: number;
}): void {
  const activeFrm = resolveActiveFormPath(opts.currentFilePath, opts.sourceCode);
  const frmLabel = activeFrm ? `${activeFrm.split('/').pop()} (UI)` : 'No Form (.frm)';
  const codeName = isUiFormFilePath(opts.currentFilePath)
    ? `${opts.formModel.appId || 'my_app'}.hr`
    : opts.currentFilePath.split('/').pop() || 'untitled.hr';
  const projectSlug = codeName.replace(/\.[^.]+$/, '') || opts.formModel.appId || 'Project';
  const projHeader = opts.body.querySelector('#vs6-project-header');
  if (projHeader) projHeader.textContent = `Project - ${projectSlug}`;
  const treeFormSpan = opts.body.querySelector('#vs6-tree-form span');
  const treeCodeSpan = opts.body.querySelector('#vs6-tree-code span');
  if (treeFormSpan) treeFormSpan.textContent = frmLabel;
  if (treeCodeSpan) treeCodeSpan.textContent = `${codeName} (Code)`;
  if (opts.viewFormBtn) {
    opts.viewFormBtn.title = activeFrm ? `View Visual Form Designer (${activeFrm.split('/').pop()})` : 'View Visual Form Designer';
  }
  if (opts.viewCodeBtn) opts.viewCodeBtn.title = `View HR-Lang Code (${codeName})`;
  const lineCount = (opts.sourceCode || '').split('\n').length;
  const appMatch = /\bapp\s+([a-zA-Z0-9_-]+)/.exec(opts.sourceCode || '');
  const appId = appMatch ? appMatch[1] : '';
  const nameMatch = /\bname\s*:\s*"([^"]+)"/.exec(opts.sourceCode || '');
  if (opts.outlineBadge) {
    opts.outlineBadge.textContent = appId ? `app ${appId} (${lineCount}L)` : `script (${lineCount}L)`;
  }
  if (opts.statusCharCount) {
    const errTag = (opts.diagnosticsCount || 0) > 0 ? ` • ${opts.diagnosticsCount} err` : '';
    opts.statusCharCount.textContent = `HR-Lang • UTF-8 • ${(opts.sourceCode || '').length} chars${errTag}`;
  }
  if (opts.templateSelect) {
    const knownKey = appId ? appId.replace(/^hr_/, '') : '';
    const existingOpt = knownKey
      ? Array.from(opts.templateSelect.options || []).find(o => o.value === knownKey)
      : undefined;
    if (existingOpt) {
      opts.templateSelect.value = knownKey;
    } else {
      let customOpt = opts.templateSelect.querySelector('option[data-custom="1"]') as HTMLOptionElement | null;
      if (!customOpt && typeof document !== 'undefined') {
        customOpt = document.createElement('option');
        customOpt.setAttribute('data-custom', '1');
        customOpt.value = '__custom__';
        opts.templateSelect.appendChild(customOpt);
      }
      if (customOpt) {
        customOpt.textContent = (nameMatch ? nameMatch[1] : '') || codeName;
        opts.templateSelect.value = '__custom__';
      }
    }
  }
}

export function resolveLinkedControlAtCursor(
  code: string,
  cursorLine: number,
  formModel: VsFormModel,
  preSplitLines?: readonly string[]
): VsFormControl | null {
  if (!formModel || !Array.isArray(formModel.controls) || formModel.controls.length === 0) return null;
  const lines = preSplitLines || (code || '').replace(/\r\n/g, '\n').split('\n');
  const idx = Math.max(0, Math.min(lines.length - 1, cursorLine - 1));
  const curLine = lines[idx] || '';
  const mustacheMatch = /\{\{\s*([a-zA-Z0-9_-]+)\s*\}\}/.exec(curLine);
  if (mustacheMatch) {
    const byId = formModel.controls.find(c => c.id === mustacheMatch[1]);
    if (byId) return byId;
  }
  const domIdMatch = /getElementById\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\)/.exec(curLine);
  if (domIdMatch) {
    const byId = formModel.controls.find(c => c.id === domIdMatch[1]);
    if (byId) return byId;
  }
  for (let i = idx; i >= 0; i--) {
    const rawLn = lines[i] || '';
    if (i < idx && /^\s*\{owo\}\s*$/.test(rawLn)) break;
    const fnMatch = /^\s*cook\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(rawLn);
    if (fnMatch) {
      const fnName = fnMatch[1];
      const byHandler = formModel.controls.find(
        c =>
          c.hrHandlerName === fnName ||
          fnName === `${c.name}_Click` ||
          fnName === `${c.name}_Change` ||
          fnName === `${c.name}_Timer`
      );
      return byHandler || null;
    }
  }
  return null;
}

export function syncLinkedControlSubbar(
  code: string,
  cursorLine: number,
  formModel: VsFormModel,
  viewMode: VsViewMode,
  jumpToFormBtn: HTMLElement | null,
  objSelect: HTMLSelectElement | null,
  onSyncSelectedControl?: (ctrlId: string) => void,
  preSplitLines?: readonly string[]
): void {
  const linked = resolveLinkedControlAtCursor(code, cursorLine, formModel, preSplitLines);
  if (jumpToFormBtn) {
    const nextId = linked ? linked.id : '';
    const nextLabel = linked ? `⇄ ${linked.name}` : '⇄ Form';
    if (jumpToFormBtn.getAttribute('data-ctrl-id') !== nextId || jumpToFormBtn.textContent !== nextLabel) {
      jumpToFormBtn.setAttribute('data-ctrl-id', nextId);
      jumpToFormBtn.textContent = nextLabel;
      jumpToFormBtn.title = linked
        ? `Jump to ${linked.name} (#${linked.id}) in Form Designer`
        : 'Jump to Form Designer';
      applySolidSurface(jumpToFormBtn, linked ? '#e3efff' : '#d4d0c8');
    }
  }
  if (linked && viewMode === VsViewMode.CodeBehind) {
    if (objSelect && objSelect.value !== linked.name) {
      const matchOpt = Array.from(objSelect.options || []).find(o => o.value === linked.name);
      if (matchOpt) objSelect.value = linked.name;
    }
    if (onSyncSelectedControl && formModel.selectedControlId !== linked.id) {
      onSyncSelectedControl(linked.id);
    }
  }
}

export function setEditorConsoleTabActive(
  logLines: HTMLElement | null,
  tabs: ReadonlyArray<HTMLElement | null>,
  activeEl: HTMLElement | null
): void {
  if (logLines) logLines.scrollTop = 0;
  for (const el of tabs) {
    if (!el) continue;
    const isAct = el === activeEl;
    const bg = isAct
      ? VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_ACTIVE
      : VS6_THEME_CONSTANTS.BG_CONSOLE_TAB_IDLE;
    applySolidSurface(el, bg);
    el.style.color = isAct ? '#ffffff' : VS6_THEME_CONSTANTS.INK_PRIMARY;
    el.style.borderColor = isAct
      ? VS6_THEME_CONSTANTS.BORDER_TAB_ACTIVE
      : VS6_THEME_CONSTANTS.BORDER_TAB_IDLE;
    el.style.fontWeight = isAct ? 'bold' : 'normal';
  }
}

export function updateEditorDebugBadge(
  debugBadge: HTMLElement | null,
  statusLeft: HTMLElement | null
): void {
  const st = HR_DEBUG_ENGINE.getState();
  if (debugBadge) {
    const nextText = `[${st}]`;
    if (debugBadge.textContent !== nextText) {
      debugBadge.textContent = nextText;
      debugBadge.style.color =
        st === VsDebugState.PausedAtBreakpoint
          ? '#b91c1c'
          : st === VsDebugState.Running
            ? '#15803d'
            : '#475569';
      debugBadge.style.backgroundColor = 'transparent';
    }
  }
  if (statusLeft && st === VsDebugState.PausedAtBreakpoint) {
    const ln = HR_DEBUG_ENGINE.getCurrentLine();
    statusLeft.textContent = ln !== null ? `Paused @ Line ${ln} [break]` : 'Breakpoint Paused [break]';
  }
}

export function applyDesignerControlPropertyEdit(opts: {
  prop: string;
  value: string;
  selIds: readonly string[];
  formModel: VsFormModel;
  formDesignerEl: HTMLElement | null;
  textarea: HTMLTextAreaElement;
  minCtrlW: number;
  minCtrlH: number;
  sanitizeColor: (raw: string | undefined, fallback: string) => string;
  setSelection: (form: VsFormModel, ids: string[], primaryId?: string) => void;
  syncObjectSelectOptions: () => void;
}): { readonly handled: boolean; readonly needsSurfaceSync: boolean } {
  const { prop, value, selIds, formModel, formDesignerEl, textarea, minCtrlW, minCtrlH } = opts;
  if (selIds.length > 1) {
    for (const id of selIds) {
      const c = formModel.controls.find(item => item.id === id);
      if (!c) continue;
      const cEl = formDesignerEl?.querySelector(`.vs6-form-ctrl[data-ctrl-id="${c.id}"]`) as HTMLElement | null;
      if (prop === 'bgColor' && /^#[0-9a-fA-F]{3,8}$/.test(value.trim())) {
        c.bgColor = value.trim();
        if (cEl) applySolidSurface(cEl, c.bgColor);
      } else if (prop === 'fgColor' && /^#[0-9a-fA-F]{3,8}$/.test(value.trim())) {
        c.fgColor = value.trim();
        if (cEl) cEl.style.color = c.fgColor;
      } else if (prop === 'width') {
        const nw = parseInt(value, 10);
        if (!isNaN(nw) && nw >= minCtrlW) { c.width = Math.min(480, nw); if (cEl) cEl.style.width = `${c.width}px`; }
      } else if (prop === 'height') {
        const nh = parseInt(value, 10);
        if (!isNaN(nh) && nh >= minCtrlH) { c.height = Math.min(320, nh); if (cEl) cEl.style.height = `${c.height}px`; }
      }
    }
    return { handled: true, needsSurfaceSync: false };
  }
  const ctrl = formModel.controls.find(c => c.id === formModel.selectedControlId);
  if (!ctrl) return { handled: false, needsSurfaceSync: false };
  const ctrlEl = formDesignerEl?.querySelector(`.vs6-form-ctrl[data-ctrl-id="${ctrl.id}"]`) as HTMLElement | null;
  let needsSurfaceSync = false;
  if (prop === 'name') {
    const cleanName = value.trim().replace(/[^a-zA-Z0-9_]/g, '');
    if (cleanName && /^[A-Za-z_]/.test(cleanName)) { ctrl.name = cleanName; opts.syncObjectSelectOptions(); }
  } else if (prop === 'id') {
    const cleanId = value.trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32);
    if (cleanId && !formModel.controls.some(o => o !== ctrl && o.id === cleanId)) {
      const oldId = ctrl.id;
      ctrl.id = cleanId;
      opts.setSelection(formModel, [cleanId], cleanId);
      textarea.value = renameControlReferencesInHrSource(textarea.value, oldId, cleanId);
      if (ctrlEl) {
        ctrlEl.setAttribute('data-ctrl-id', cleanId);
        ctrlEl.querySelectorAll('.vs6-ctrl-resize-handle').forEach(h => h.setAttribute('data-ctrl-id', cleanId));
      }
    }
  } else if (prop === 'caption') {
    ctrl.caption = value;
    needsSurfaceSync = true;
  } else if (prop === 'bgColor') {
    ctrl.bgColor = value;
    if (ctrlEl) applySolidSurface(ctrlEl, opts.sanitizeColor(ctrl.bgColor, VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON));
  } else if (prop === 'fgColor') {
    ctrl.fgColor = value;
    if (ctrlEl) ctrlEl.style.color = opts.sanitizeColor(ctrl.fgColor, VS6_THEME_CONSTANTS.INK_PRIMARY);
    if (ctrl.kind === VsControlKind.ProgressBar || ctrl.kind === VsControlKind.Frame) needsSurfaceSync = true;
  } else if (prop === 'width') {
    ctrl.width = Math.max(minCtrlW, Math.min(480, parseInt(value, 10) || ctrl.width));
    if (ctrlEl) ctrlEl.style.width = `${ctrl.width}px`;
  } else if (prop === 'height') {
    ctrl.height = Math.max(minCtrlH, Math.min(320, parseInt(value, 10) || ctrl.height));
    if (ctrlEl) ctrlEl.style.height = `${ctrl.height}px`;
  } else if (prop === 'x') {
    ctrl.x = Math.max(0, Math.min(600, parseInt(value, 10) || 0));
    if (ctrlEl) ctrlEl.style.left = `${ctrl.x}px`;
  } else if (prop === 'y') {
    ctrl.y = Math.max(0, Math.min(440, parseInt(value, 10) || 0));
    if (ctrlEl) ctrlEl.style.top = `${ctrl.y}px`;
  } else if (prop === 'handler') {
    const cleanFn = value.trim().replace(/[^a-zA-Z0-9_]/g, '');
    if (cleanFn && /^[A-Za-z_]/.test(cleanFn)) {
      const oldFn = ctrl.hrHandlerName;
      ctrl.hrHandlerName = cleanFn;
      textarea.value = renameControlReferencesInHrSource(textarea.value, '', '', oldFn, cleanFn);
    }
  }
  return { handled: true, needsSurfaceSync };
}

export function updateEditorWindowTitle(
  body: HTMLElement,
  wm: WindowManagerInterface | undefined,
  nextWinTitle: string
): void {
  const winEl =
    typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null;
  const titleSpan = winEl
    ? winEl.querySelector('.window-title > span:last-child') || winEl.querySelector('.window-title span')
    : null;
  if (titleSpan) titleSpan.textContent = nextWinTitle;
  const edWin = wm?.getWindow(AppId.Editor);
  if (edWin) {
    edWin.title = nextWinTitle;
    const tbSpan = edWin.taskbarButton?.querySelector('span:last-child');
    if (tbSpan) {
      tbSpan.textContent =
        nextWinTitle.length > 18 ? `${nextWinTitle.slice(0, 17).trimEnd()}\u2026` : nextWinTitle;
    }
  }
}

export function syncEditorWindowIdentity(
  body: HTMLElement,
  wm: WindowManagerInterface | undefined,
  outline: HrOutlineInfo,
  activeFileEl: HTMLElement | null,
  templateSelect: HTMLSelectElement | null,
  dirPrefix: string = '/mnt/exfat'
): string {
  const derivedFile = `${outline.appId}.hr`;
  const cleanDir = dirPrefix.replace(/\/+$/, '') || '/mnt/exfat';
  const nextPath = `${cleanDir}/${derivedFile}`;
  if (activeFileEl) activeFileEl.textContent = nextPath;
  updateEditorWindowTitle(body, wm, `${derivedFile} - ${VS6_THEME_CONSTANTS.IDE_TITLE_BASE}`);
  if (templateSelect) {
    const knownKey = outline.appId.replace(/^hr_/, '');
    const existingOpt = Array.from(templateSelect.options || []).find(o => o.value === knownKey);
    if (existingOpt) {
      templateSelect.value = knownKey;
    } else {
      let customOpt = templateSelect.querySelector('option[data-custom="1"]') as HTMLOptionElement | null;
      if (!customOpt && typeof document !== 'undefined') {
        customOpt = document.createElement('option');
        customOpt.setAttribute('data-custom', '1');
        customOpt.value = '__custom__';
        templateSelect.appendChild(customOpt);
      }
      if (customOpt) {
        customOpt.textContent = outline.appName || derivedFile;
        templateSelect.value = '__custom__';
      }
    }
  }
  return nextPath;
}

export function triggerBrowserDownload(filename: string, dataUri: string): void {
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') return;
  try {
    const a = document.createElement('a');
    a.href = dataUri;
    a.download = filename;
    a.style.display = 'none';
    if (document.body && typeof document.body.appendChild === 'function') {
      document.body.appendChild(a);
      if (typeof a.click === 'function') a.click();
      if (typeof a.remove === 'function') a.remove();
    }
  } catch (err) {
    console.debug('[HR-Code 6.0] Download trigger notice:', err);
  }
}

export function renderExportLinksHtml(
  pkg: HrAppPackage,
  srcText: string
): { cleanId: string; hrappUri: string; html: string } {
  const cleanId = pkg.manifest.id.replace(/^app-/, '');
  const hrappUri = `data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(pkg, null, 2))}`;
  const hrSrcUri = `data:text/plain;charset=utf-8,${encodeURIComponent(srcText)}`;
  const wasmUri = pkg.wasmBase64 ? `data:application/wasm;base64,${pkg.wasmBase64}` : '';
  return {
    cleanId,
    hrappUri,
    html:
      `<div style="margin-top:3px;display:flex;gap:6px;align-items:center;"><a id="ed-dl-hrapp-link" href="${hrappUri}" download="${escapeHtmlFast(cleanId)}.hrapp" style="background-color:#16a34a;color:#ffffff;padding:1px 6px;text-decoration:none;font-weight:bold;">Download ${escapeHtmlFast(cleanId)}.hrapp</a>` +
      (wasmUri
        ? `<a id="ed-dl-wasm-link" href="${wasmUri}" download="${escapeHtmlFast(cleanId)}.wasm" style="background-color:#0369a1;color:#ffffff;padding:1px 6px;text-decoration:none;font-weight:bold;">Download ${escapeHtmlFast(cleanId)}.wasm</a>`
        : '') +
      `<a id="ed-dl-hr-link" href="${hrSrcUri}" download="${escapeHtmlFast(cleanId)}.hr" style="background-color:#0284c7;color:#ffffff;padding:1px 6px;text-decoration:none;font-weight:bold;">Download ${escapeHtmlFast(cleanId)}.hr</a></div>`,
  };
}

export function applyEditorViewModeChrome(opts: {
  body: HTMLElement;
  formDesignerEl: HTMLElement;
  syntaxView: HTMLElement;
  textarea: HTMLTextAreaElement;
  rawBackdrop: HTMLElement | null;
  viewFormBtn: HTMLElement | null;
  viewCodeBtn: HTMLElement | null;
  statusLeft: HTMLElement | null;
  currentFilePath: string;
  isForm: boolean;
  syntaxMode: boolean;
  placePane: (el: HTMLElement, show: boolean) => void;
}): void {
  const { body, formDesignerEl, syntaxView, textarea, rawBackdrop, viewFormBtn, viewCodeBtn, statusLeft, isForm, syntaxMode, placePane } = opts;
  const subbarEl = body.querySelector('.editor-subbar') as HTMLElement | null;
  if (subbarEl) subbarEl.style.display = isForm ? 'none' : 'flex';
  placePane(formDesignerEl, isForm);
  placePane(syntaxView, !isForm && syntaxMode);
  if (rawBackdrop) {
    placePane(rawBackdrop, !isForm && !syntaxMode);
    if (!isForm && !syntaxMode) {
      rawBackdrop.style.zIndex = '2';
      rawBackdrop.innerHTML = renderRawSyntaxBackdropHtml(textarea.value || '');
    }
  }
  if (!isForm && !syntaxMode) {
    textarea.style.display = 'block';
    textarea.style.left = '0px';
    textarea.style.top = '0px';
    textarea.style.width = '100%';
    textarea.style.height = '100%';
    textarea.style.padding = '6px 8px';
    textarea.style.fontSize = '11.5px';
    textarea.style.lineHeight = '17px';
    textarea.style.background = 'transparent';
    textarea.style.backgroundColor = 'transparent';
    textarea.style.backgroundImage = 'none';
    textarea.style.color = 'transparent';
    textarea.style.caretColor = '#0f172a';
    textarea.style.zIndex = '3';
    if (rawBackdrop) {
      rawBackdrop.scrollTop = textarea.scrollTop || 0;
      rawBackdrop.scrollLeft = textarea.scrollLeft || 0;
    }
  } else {
    placePane(textarea, false);
  }
  if (viewFormBtn) {
    const formBg = isForm ? '#ffffff' : '#d4d0c8';
    viewFormBtn.style.fontWeight = isForm ? 'bold' : 'normal';
    applySolidSurface(viewFormBtn, formBg);
    refreshServoToolIconBg(viewFormBtn, formBg);
  }
  if (viewCodeBtn) {
    const codeBg = isForm ? '#d4d0c8' : '#ffffff';
    viewCodeBtn.style.fontWeight = isForm ? 'normal' : 'bold';
    applySolidSurface(viewCodeBtn, codeBg);
    refreshServoToolIconBg(viewCodeBtn, codeBg);
  }
  if (statusLeft) {
    const activeName = opts.currentFilePath.split('/').pop() || 'untitled.hr';
    statusLeft.textContent = isForm ? `${activeName} (Form Designer)` : `${activeName} (Code View)`;
  }
  const treeFormEl = body.querySelector('#vs6-tree-form') as HTMLElement | null;
  const treeCodeEl = body.querySelector('#vs6-tree-code') as HTMLElement | null;
  if (treeFormEl) { treeFormEl.style.fontWeight = isForm ? 'bold' : 'normal'; treeFormEl.style.color = isForm ? '#000080' : '#334155'; applySolidSurface(treeFormEl, isForm ? '#dbeafe' : '#ffffff'); }
  if (treeCodeEl) { treeCodeEl.style.fontWeight = isForm ? 'normal' : 'bold'; treeCodeEl.style.color = isForm ? '#334155' : '#000080'; applySolidSurface(treeCodeEl, isForm ? '#ffffff' : '#dbeafe'); }
}

export function bindEditorSyntaxViewClick(opts: {
  syntaxView: HTMLElement;
  textarea: HTMLTextAreaElement;
  cursor: EditorCursor2DController;
  posInfo: HTMLElement | null;
  wm?: WindowManagerInterface;
  ideBrand: string;
  getFileName: () => string;
  syncSyntaxView: () => void;
  renderDebuggerLocalsInConsole: () => void;
  onJumpToUiControl?: (ctrlId: string) => void;
}): void {
  opts.syntaxView.ondblclick = (e: MouseEvent) => {
    const target = e.target as HTMLElement | null;
    const uiLink = target?.closest('.ed-ui-link') as HTMLElement | null;
    const ctrlId = uiLink?.getAttribute('data-ctrl-id') || '';
    if (ctrlId && opts.onJumpToUiControl) {
      e.preventDefault();
      e.stopPropagation();
      opts.onJumpToUiControl(ctrlId);
    }
  };
  opts.syntaxView.onclick = (e: MouseEvent) => {
    if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof opts.syntaxView.focus === 'function') {
      opts.syntaxView.focus({ preventScroll: true });
    }
    const target = e.target as HTMLElement | null;
    if (!target) return;
    const uiLink = target.closest('.ed-ui-link') as HTMLElement | null;
    if (uiLink && (e.ctrlKey || e.metaKey) && opts.onJumpToUiControl) {
      const ctrlId = uiLink.getAttribute('data-ctrl-id') || '';
      if (ctrlId) {
        e.preventDefault();
        e.stopPropagation();
        opts.onJumpToUiControl(ctrlId);
        return;
      }
    }
    const bkptGutter = target.closest('.ed-bkpt-gutter') as HTMLElement | null;
    if (bkptGutter) {
      e.stopPropagation();
      const ln = parseInt(bkptGutter.getAttribute('data-bkpt-line') || '1', 10);
      if (!isNaN(ln)) {
        opts.cursor.line = ln;
        opts.cursor.col = 1;
        const added = HR_DEBUG_ENGINE.toggleBreakpoint(ln);
        opts.syncSyntaxView();
        opts.renderDebuggerLocalsInConsole();
        const fileLbl = opts.getFileName();
        opts.wm?.notify(added ? `Breakpoint set at ${fileLbl}:${ln}` : `Cleared breakpoint at ${fileLbl}:${ln}`, 'info', opts.ideBrand);
      }
      return;
    }
    const row = target.closest('.ed-code-row') as HTMLElement | null;
    if (!row) return;
    const sel = typeof window !== 'undefined' && typeof window.getSelection === 'function' ? window.getSelection() : null;
    if (sel && sel.toString().length > 0) return;
    const ln = parseInt(row.getAttribute('data-line') || '1', 10);
    if (isNaN(ln)) return;
    opts.cursor.line = ln;
    const lineEl = row.querySelector('.ed-line-content') as HTMLElement | null;
    const lines = (opts.textarea.value || '').split('\n');
    const rawLen = (lines[ln - 1] || '').length;
    if (lineEl && typeof lineEl.getBoundingClientRect === 'function' && e.clientX > 0) {
      const rect = lineEl.getBoundingClientRect();
      const relX = Math.max(0, e.clientX - rect.left - 6);
      opts.cursor.col = Math.max(1, Math.min(rawLen + 1, Math.round(relX / 6.6) + 1));
    } else {
      opts.cursor.col = Math.min(opts.cursor.col, rawLen + 1);
    }
    if (opts.posInfo) opts.posInfo.textContent = `Ln ${opts.cursor.line}, Col ${opts.cursor.col}`;
    opts.syncSyntaxView();
  };
}
