/**
 * HR-Code 6.0 IDE & HR-Lang Studio
 * ================================
 * Interactive IDE for writing, compiling, debugging, packaging, and deploying
 * HR-Lang native applications with web-based UI layers directly to the desktop.
 */

import { AppDefinition, AppId, BOUND_DOM_ELEMENTS, EDITOR_OPEN_FILE_HOOKS, StartMenuSlot, WINDOW_CLOSE_HOOKS, WindowManagerInterface } from '../core/types';
import { applySolidSurface, isStandardRgbBrowser } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { hydrateServoToolIcons, refreshServoToolIconBg } from '../ui/vs6_icons';
import { HrAppPackage, HrCompiler, HrAppInstaller } from '../core/hr_sdk';
import { CodeSelectionRange, HR_CODE_SNIPPETS, escapeHtmlFast, extractHrOutline, formatHrSource, renderNumberedCodeHtml, renderRawSyntaxBackdropHtml, renderSingleNumberedCodeRowInnerHtml } from '../core/hr_syntax';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';
import { HR_WASM_BACKEND } from '../core/hr_wasm_backend';
import { HR_DEBUG_ENGINE, VS6_SVG_ICONS, VS6_THEME_CONSTANTS, VsDebugState, VsFormModel, VsViewMode, createDefaultVsFormModel, renderVs6LocalsHtml, syncFormControlsIntoHrSource, syncFormModelFromHrSource } from '../core/hr_debugger';
import { createNewHrProjectScaffold, isUiFormFilePath, loadCompanionFormModel, parseFrmToFormModel, serializeFormModelToFrm, shouldDefaultToFormDesigner } from '../core/hr_form_file';
import { createEditorDesignerController } from './editor_designer';
import { createEditorAutocompleteController } from './editor_autocomplete';
import { EditorCursor2DController, SAMPLE_HR_APPS, bindEditorFindAndOperatorControls, bindEditorScrollbar, bindUnfocusedEditorKeydown, renderEditorHtml, syncEditorWindowIdentity, updateEditorWindowTitle } from './editor_chrome';
import { bindEditorConsoleAndRepl, bindEditorDebugToolbar, bindEditorMenuBarDropdown, bindEditorPaneSplitters, exportEditorPackageToUsbAndHub, formatCompilerBuildLogsHtml, openEditorDiskDialog, persistEditorPackageToExfat, readEditorDiskFileAsync, refreshEditorDiskSelect, saveEditorBufferToDisk } from './editor_menus';

export { SAMPLE_HR_APPS, renderEditorHtml };

const IDE_BRAND = VS6_THEME_CONSTANTS.IDE_TITLE_BASE;
let editorInitialFile: { path: string; content: string } | null = null;

export function openFileInEditor(wm: WindowManagerInterface, path: string, content: string): void {
  const existing = wm.getWindow(AppId.Editor);
  if (existing && existing.contentRendered) {
    wm.focusWindow(AppId.Editor);
    const bodyEl = existing.element.querySelector('.window-body') as HTMLElement | null;
    const openHook =
      (bodyEl ? EDITOR_OPEN_FILE_HOOKS.get(bodyEl) : undefined) ||
      EDITOR_OPEN_FILE_HOOKS.get(existing.element);
    if (bodyEl && bodyEl.dataset) {
      bodyEl.dataset.filePath = path;
    }
    if (openHook) {
      openHook(path, content);
    } else {
      const textarea = existing.element.querySelector('#ed-code') as HTMLTextAreaElement | null;
      const activeFileEl = existing.element.querySelector('#ed-active-file') as HTMLElement | null;
      if (activeFileEl) activeFileEl.textContent = path;
      if (textarea) {
        textarea.value = content;
        if (typeof textarea.oninput === 'function') {
          textarea.oninput.call(textarea, new Event('input'));
        }
      }
      if (bodyEl) {
        updateEditorWindowTitle(bodyEl, wm, `${path.split('/').pop() || 'untitled'} - ${IDE_BRAND}`);
      }
    }
    wm.notify(`Opened ${path}`, 'info', IDE_BRAND);
  } else {
    editorInitialFile = { path, content };
    EditorApp.launch(wm);
  }
}

export function bindEditorControls(
  body: HTMLElement,
  wmArg?: WindowManagerInterface,
  initialPath: string = '/mnt/exfat/hr_counter.hr'
): void {
  const textarea = body.querySelector('#ed-code') as HTMLTextAreaElement | null;
  if (!textarea) return;
  if (BOUND_DOM_ELEMENTS.has(body)) return;
  BOUND_DOM_ELEMENTS.add(body);

  const wm: WindowManagerInterface | undefined =
    wmArg || (typeof window !== 'undefined' ? window.__hros_wm : undefined);
  const activeFileEl = body.querySelector('#ed-active-file') as HTMLElement | null;

  let currentFilePath =
    (body.dataset && body.dataset.filePath) ||
    (activeFileEl?.textContent || '').trim() ||
    initialPath;
  const exfatSelectEl = body.querySelector('#ed-exfat-select') as HTMLSelectElement | null;
  const cursor = new EditorCursor2DController();
  const setCurrentFilePath = (nextPath: string): void => {
    currentFilePath = nextPath;
    cursor.filePath = nextPath;
    if (body.dataset) body.dataset.filePath = nextPath;
    if (activeFileEl) activeFileEl.textContent = nextPath;
    refreshEditorDiskSelect(exfatSelectEl, nextPath);
  };
  setCurrentFilePath(currentFilePath);
  if (exfatSelectEl) {
    exfatSelectEl.onfocus = () => refreshEditorDiskSelect(exfatSelectEl, currentFilePath);
    exfatSelectEl.onmousedown = () => refreshEditorDiskSelect(exfatSelectEl, currentFilePath);
  }
  bindEditorPaneSplitters(body);

  const diagnosticsMap = new Map<number, string>();
  const startCompiler = (): void => { void HR_WASM_BACKEND.ensureRustCompilerLoaded(); };
  if (typeof setTimeout === 'function') setTimeout(startCompiler, 0); else startCompiler();
  let activeFindQuery = '';
  let viewMode: VsViewMode = VsViewMode.FormDesigner;
  let syntaxMode = true;
  let lastCompiledPkg: HrAppPackage | undefined;
  const companionFrmInit =
    (typeof VFS_INSTANCE !== 'undefined' &&
      (VFS_INSTANCE.readFile('/mnt/exfat/Form1.frm') || VFS_INSTANCE.readFile('/tmp/Form1.frm'))) ||
    null;
  const formModel: VsFormModel =
    (isUiFormFilePath(currentFilePath) && parseFrmToFormModel(textarea.value)) ||
    (typeof companionFrmInit === 'string' && parseFrmToFormModel(companionFrmInit)) ||
    createDefaultVsFormModel();
  if (
    !isUiFormFilePath(currentFilePath) &&
    textarea.value &&
    textarea.value !== SAMPLE_HR_APPS.counter
  ) {
    syncFormModelFromHrSource(formModel, textarea.value);
  }

  const status = body.querySelector('#ed-char-count') as HTMLElement | null;
  const statusLeft = body.querySelector('#ed-status-left') as HTMLElement | null;
  const posInfo = body.querySelector('#ed-pos-info') as HTMLElement | null;
  const outlineBadge = body.querySelector('#ed-outline-badge') as HTMLElement | null;
  const debugBadge = body.querySelector('#ed-debug-mode-badge') as HTMLElement | null;
  hydrateServoToolIcons(body, '.ed-btn, .vs6-tool-btn, .vs6-icon-host', '#d4d0c8');
  const syntaxView = body.querySelector('#ed-syntax-view') as HTMLElement | null;
  const rawBackdrop = body.querySelector('#ed-raw-backdrop') as HTMLElement | null;
  const formDesignerEl = body.querySelector('#ed-form-designer') as HTMLElement | null;
  const propsContainer = body.querySelector('#vs6-props-container') as HTMLElement | null;
  const objSelect = body.querySelector('#vs6-obj-select') as HTMLSelectElement | null;
  const procSelect = body.querySelector('#vs6-proc-select') as HTMLSelectElement | null;
  const viewFormBtn = body.querySelector('#ed-view-form-btn') as HTMLElement | null;
  const viewCodeBtn = body.querySelector('#ed-view-code-btn') as HTMLElement | null;
  const usbExportBtn = body.querySelector('#ed-usb-export-btn') as HTMLElement | null;
  const pauseBtn = body.querySelector('#ed-pause-btn') as HTMLElement | null;
  const stopBtn = body.querySelector('#ed-stop-btn') as HTMLElement | null;
  const bkptBtn = body.querySelector('#ed-bkpt-btn') as HTMLElement | null;
  const stepOverBtn = body.querySelector('#ed-step-over-btn') as HTMLElement | null;
  const stepIntoBtn = body.querySelector('#ed-step-into-btn') as HTMLElement | null;
  const modeBtn = body.querySelector('#ed-mode-btn') as HTMLElement | null;
  const formatBtn = body.querySelector('#ed-format-btn') as HTMLElement | null;
  const templateSelect = body.querySelector('#ed-template-select') as HTMLSelectElement | null;
  const exfatSelect = exfatSelectEl;
  const compileBtn = body.querySelector('#ed-compile-btn') as HTMLElement | null;
  const runBtn = body.querySelector('#ed-run-btn') as HTMLElement | null;
  const deployBtn = body.querySelector('#ed-deploy-btn') as HTMLElement | null;
  const logLines = body.querySelector('#ed-log-lines') as HTMLElement | null;
  const tabLocals = body.querySelector('#ed-tab-locals') as HTMLElement | null;
  const tabStack = body.querySelector('#ed-tab-stack') as HTMLElement | null;
  const tabLogs = body.querySelector('#ed-tab-logs') as HTMLElement | null;
  const tabAst = body.querySelector('#ed-tab-ast') as HTMLElement | null;
  const tabPkg = body.querySelector('#ed-tab-pkg') as HTMLElement | null;
  const tabImmediate = body.querySelector('#ed-tab-immediate') as HTMLElement | null;
  const tabWasi = body.querySelector('#ed-tab-wasi') as HTMLElement | null;
  const saveBtn = body.querySelector('#ed-save') as HTMLElement | null;
  const openBtn = body.querySelector('#ed-open') as HTMLElement | null;
  const closeFileBtn = body.querySelector('#ed-close-file') as HTMLElement | null;
  const newBtn = body.querySelector('#ed-new') as HTMLElement | null;
  const menuDropdown = body.querySelector('#ed-menubar-dropdown') as HTMLElement | null;

  const setConsoleTabActive = (activeEl: HTMLElement | null): void => {
    if (logLines) logLines.scrollTop = 0;
    [tabLocals, tabStack, tabLogs, tabAst, tabPkg, tabImmediate, tabWasi].forEach(el => {
      if (!el) return;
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
    });
  };

  const renderDebuggerLocalsInConsole = (): void => {
    if (!logLines) return;
    setConsoleTabActive(tabLocals);
    logLines.innerHTML = renderVs6LocalsHtml(
      HR_DEBUG_ENGINE.getLocals(),
      HR_DEBUG_ENGINE.getState(),
      HR_DEBUG_ENGINE.getCurrentLine(),
      HR_DEBUG_ENGINE.getBreakpoints()
    );
  };

  const updateDebugBadge = (): void => {
    const st = HR_DEBUG_ENGINE.getState();
    if (debugBadge) {
      debugBadge.textContent = `[${st}]`;
      debugBadge.style.color =
        st === VsDebugState.PausedAtBreakpoint
          ? '#b91c1c'
          : st === VsDebugState.Running
            ? '#15803d'
            : '#475569';
      debugBadge.style.backgroundColor = 'transparent';
    }
    if (statusLeft && st === VsDebugState.PausedAtBreakpoint) {
      const ln = HR_DEBUG_ENGINE.getCurrentLine();
      statusLeft.textContent = ln !== null ? `Paused @ Line ${ln} [break]` : 'Breakpoint Paused [break]';
    }
  };

  const placePane = (el: HTMLElement, show: boolean): void => {
    el.style.display = 'block';
    el.style.left = show ? '0px' : '-3000px';
    el.style.top = show ? '0px' : '-3000px';
    el.style.zIndex = show ? '3' : '1';
  };

  let lastRenderedSyntaxKey = '';
  const isFirstEditorBind = !(body.dataset && body.dataset.editorOpenedOnce === '1');
  if (body.dataset) body.dataset.editorOpenedOnce = '1';
  if (
    isFirstEditorBind &&
    syntaxView &&
    typeof syntaxView.querySelector === 'function' &&
    syntaxView.querySelector('.ed-code-row') &&
    (textarea.value || SAMPLE_HR_APPS.counter) === SAMPLE_HR_APPS.counter
  ) {
    lastRenderedSyntaxKey = `${SAMPLE_HR_APPS.counter}::1:1::none::::`;
  }

  const { rail: vscrollRail, updateThumb: updateEditorScrollThumb } = bindEditorScrollbar(
    body,
    syntaxView,
    () => (textarea.value || '').split('\n').length
  );

  let lastSyncedAppId = extractHrOutline(textarea.value || SAMPLE_HR_APPS.counter).appId;
  let prevRenderedLines: string[] = [];
  let prevActiveLine = -1;
  let prevPausedLine: number | null = null;
  let prevBkptKey = '';
  let prevDiagKey = '';
  let prevFindQuery = '';
  let prevSel: CodeSelectionRange | null = null;

  const syncSyntaxView = (): void => {
    const code = (textarea.value || '').replace(/\r\n/g, '\n');
    if (typeof window !== 'undefined') {
      window.__vs6_active_source = code;
    }
    if (rawBackdrop && !syntaxMode && viewMode === VsViewMode.CodeBehind) {
      rawBackdrop.innerHTML = renderRawSyntaxBackdropHtml(code);
      rawBackdrop.scrollTop = textarea.scrollTop || 0;
      rawBackdrop.scrollLeft = textarea.scrollLeft || 0;
    }
    const lines = code.split('\n');
    cursor.clampToSource(code);
    const bkptSet = new Set<number>(HR_DEBUG_ENGINE.getBreakpoints());
    const bkptKey = Array.from(bkptSet).join(',');
    const pausedLine = HR_DEBUG_ENGINE.getCurrentLine();
    const curSel = cursor.getNormalizedSelection();
    const selKey = curSel ? `${curSel.startLine}:${curSel.startCol}-${curSel.endLine}:${curSel.endCol}` : '';
    updateDebugBadge();
    if (posInfo) posInfo.textContent = `Ln ${cursor.line}, Col ${cursor.col}`;
    if (vscrollRail) {
      vscrollRail.style.display = viewMode === VsViewMode.CodeBehind && syntaxMode ? 'flex' : 'none';
    }
    if (syntaxView) {
      const diagKey = Array.from(diagnosticsMap.entries())
        .map(([k, v]) => `${k}:${v}`)
        .join('|');
      const syntaxKey = `${code}::${cursor.line}:${cursor.col}::${pausedLine ?? 'none'}::${bkptKey}::${diagKey}::${activeFindQuery}::${selKey}`;
      if (syntaxKey !== lastRenderedSyntaxKey) {
        lastRenderedSyntaxKey = syntaxKey;
        const canPatchRows =
          prevRenderedLines.length === lines.length &&
          activeFindQuery === prevFindQuery &&
          bkptKey === prevBkptKey &&
          diagKey === prevDiagKey &&
          Boolean(syntaxView.children && syntaxView.children.length === lines.length);
        if (canPatchRows && syntaxView.children) {
          const dirty = new Set<number>();
          if (prevActiveLine >= 1 && prevActiveLine <= lines.length) dirty.add(prevActiveLine);
          dirty.add(cursor.line);
          if (prevPausedLine !== null && prevPausedLine >= 1 && prevPausedLine <= lines.length) dirty.add(prevPausedLine);
          if (pausedLine !== null && pausedLine >= 1 && pausedLine <= lines.length) dirty.add(pausedLine);
          if (prevSel) {
            for (let ln = prevSel.startLine; ln <= prevSel.endLine; ln++) dirty.add(ln);
          }
          if (curSel) {
            for (let ln = curSel.startLine; ln <= curSel.endLine; ln++) dirty.add(ln);
          }
          for (let i = 0; i < lines.length; i++) {
            if (lines[i] !== prevRenderedLines[i]) dirty.add(i + 1);
          }
          dirty.forEach(lineNum => {
            const rowEl = syntaxView.children[lineNum - 1] as HTMLElement | undefined;
            if (!rowEl) return;
            const part = renderSingleNumberedCodeRowInnerHtml({
              lineNum,
              rawLine: lines[lineNum - 1] || '',
              activeLine: cursor.line,
              breakpointLines: bkptSet,
              execPausedLine: pausedLine,
              diagnostics: diagnosticsMap,
              activeCol: cursor.col,
              searchQuery: activeFindQuery,
              selection: curSel,
            });
            rowEl.className = part.hasDiag ? 'ed-code-row ed-code-row-error' : 'ed-code-row';
            rowEl.style.backgroundColor = part.rowBg;
            rowEl.innerHTML = part.innerHtml;
          });
        } else {
          syntaxView.innerHTML = renderNumberedCodeHtml(
            code,
            cursor.line,
            bkptSet,
            pausedLine,
            diagnosticsMap,
            cursor.col,
            activeFindQuery,
            curSel
          );
        }
        prevRenderedLines = lines;
        prevActiveLine = cursor.line;
        prevPausedLine = pausedLine;
        prevBkptKey = bkptKey;
        prevDiagKey = diagKey;
        prevFindQuery = activeFindQuery;
        prevSel = curSel;
      }
      const targetLn = pausedLine || cursor.line;
      const visH = syntaxView.clientHeight || 272;
      const targetTop = (targetLn - 1) * 17;
      if (targetTop < syntaxView.scrollTop || targetTop + 17 > syntaxView.scrollTop + visH) {
        syntaxView.scrollTop = Math.max(0, targetTop - Math.floor(visH / 3));
      }
      updateEditorScrollThumb(lines.length);
    }
    const outline = extractHrOutline(code);
    if (outlineBadge) outlineBadge.textContent = `app ${outline.appId} (${outline.lineCount}L)`;
    if (
      outline.appId &&
      outline.appId !== 'unknown' &&
      outline.appId !== 'hr_script' &&
      outline.appId !== lastSyncedAppId
    ) {
      lastSyncedAppId = outline.appId;
      const activePath = (body.dataset && body.dataset.filePath) || currentFilePath;
      const dirPrefix = activePath.includes('/')
        ? activePath.slice(0, activePath.lastIndexOf('/')) || '/mnt/exfat'
        : '/mnt/exfat';
      setCurrentFilePath(
        syncEditorWindowIdentity(body, wm, outline, activeFileEl, templateSelect, dirPrefix)
      );
    }
    if (status) {
      const errTag = diagnosticsMap.size > 0 ? ` • ${diagnosticsMap.size} err` : '';
      status.textContent = `HR-Lang • UTF-8 • ${code.length} chars${errTag}`;
    }
  };

  let designerCtrl = {
    renderFormSurface: (_forceRebuild?: boolean): void => {},
    bindPropertiesSheetControls: (_forceRebuild?: boolean): void => {},
    syncObjectSelectOptions: (): void => {},
    deleteSelectedControl: (): void => {},
  };

  const autocompleteCtrl = createEditorAutocompleteController({
    syntaxView,
    textarea,
    cursor,
    isSyntaxMode: () => syntaxMode,
    isCodeBehind: () => viewMode === VsViewMode.CodeBehind,
    syncSyntaxView,
    onStatusHint: (msg: string) => {
      if (statusLeft) statusLeft.textContent = msg;
    },
  });

  const switchViewMode = (targetMode: VsViewMode): void => {
    viewMode = targetMode;
    if (viewMode !== VsViewMode.CodeBehind || !syntaxMode) {
      autocompleteCtrl.close();
    }
    if (formDesignerEl && syntaxView && textarea) {
      const isForm = viewMode === VsViewMode.FormDesigner;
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
        textarea.style.width = 'calc(100% - 15px)';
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
      if (isForm) {
        designerCtrl.renderFormSurface(false);
      } else {
        if (modeBtn) {
          modeBtn.title = syntaxMode ? 'Switch to Raw Textarea' : 'Switch to Syntax View';
          modeBtn.setAttribute('aria-pressed', syntaxMode ? 'false' : 'true');
          applySolidSurface(modeBtn, syntaxMode ? '#d4d0c8' : '#ffffff');
        }
        syncSyntaxView();
      }
    }
  };

  designerCtrl = createEditorDesignerController({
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
    getViewMode: () => viewMode,
    switchViewMode,
    syncSyntaxView,
    setCursorPosition: (ln, col) => {
      cursor.line = ln;
      cursor.col = col;
    },
  });

  designerCtrl.bindPropertiesSheetControls(false);
  designerCtrl.syncObjectSelectOptions();

  let openWasiInConsole: (target?: string, autoRun?: boolean) => void = () => {};
  const refreshFormUi = (filePath: string, note: string, showForm: boolean): void => {
    setCurrentFilePath(filePath);
    diagnosticsMap.clear();
    designerCtrl.renderFormSurface(true);
    designerCtrl.bindPropertiesSheetControls(true);
    designerCtrl.syncObjectSelectOptions();
    switchViewMode(showForm ? VsViewMode.FormDesigner : VsViewMode.CodeBehind);
    const fileName = filePath.split('/').pop() || 'untitled.hr';
    updateEditorWindowTitle(body, wm, `${fileName} - ${IDE_BRAND}`);
    if (statusLeft) statusLeft.textContent = showForm ? `${fileName} (Form Designer)` : fileName;
    if (logLines) {
      setConsoleTabActive(tabLogs);
      logLines.innerHTML = `<span style="color:${VS6_THEME_CONSTANTS.INK_INFO};font-weight:bold;">${note}</span>`;
    }
  };
  const applyOpenedFile = (filePath: string, content: string): void => {
    if (filePath.toLowerCase().endsWith('.wasm')) {
      setCurrentFilePath(filePath);
      const fn = filePath.split('/').pop() || 'module.wasm';
      updateEditorWindowTitle(body, wm, `${fn} - ${IDE_BRAND}`);
      if (statusLeft) statusLeft.textContent = `WASI Module: ${fn}`;
      openWasiInConsole(filePath, true);
      return;
    }
    if (isUiFormFilePath(filePath)) {
      const parsedFrm = parseFrmToFormModel(content);
      if (parsedFrm) Object.assign(formModel, parsedFrm);
      refreshFormUi(filePath, `Opened UI form ${escapeHtmlFast(filePath)} (${formModel.controls.length} controls) in Form Designer.`, true);
      return;
    }
    cursor.pushUndo(textarea.value);
    textarea.value = content;
    cursor.line = 1;
    cursor.col = 1;
    lastSyncedAppId = extractHrOutline(content).appId;
    const compFrm = typeof VFS_INSTANCE !== 'undefined' ? loadCompanionFormModel(filePath, content, p => VFS_INSTANCE.readFile(p)) : null;
    if (compFrm && compFrm.appId === lastSyncedAppId) Object.assign(formModel, compFrm);
    else syncFormModelFromHrSource(formModel, content);
    const showForm = shouldDefaultToFormDesigner(filePath, content);
    refreshFormUi(filePath, `Loaded ${escapeHtmlFast(filePath)} (${content.length} bytes)${showForm ? ' — Form Designer active (click Code for logic)' : ''}`, showForm);
  };

  const hostWinEl =
    typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null;
  EDITOR_OPEN_FILE_HOOKS.set(body, applyOpenedFile);
  if (hostWinEl) {
    EDITOR_OPEN_FILE_HOOKS.set(hostWinEl, applyOpenedFile);
  }

  if (syntaxView) {
    syntaxView.onclick = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target) return;
      const bkptGutter = target.closest('.ed-bkpt-gutter') as HTMLElement | null;
      if (bkptGutter) {
        e.stopPropagation();
        const ln = parseInt(bkptGutter.getAttribute('data-bkpt-line') || '1', 10);
        if (!isNaN(ln)) {
          cursor.line = ln;
          cursor.col = 1;
          const added = HR_DEBUG_ENGINE.toggleBreakpoint(ln);
          syncSyntaxView();
          renderDebuggerLocalsInConsole();
          wm?.notify(
            added ? `Breakpoint set at Form1.hr:${ln}` : `Cleared breakpoint at Form1.hr:${ln}`,
            'info',
            IDE_BRAND
          );
        }
        return;
      }
      const row = target.closest('.ed-code-row') as HTMLElement | null;
      if (row) {
        const sel =
          typeof window !== 'undefined' && typeof window.getSelection === 'function'
            ? window.getSelection()
            : null;
        if (sel && sel.toString().length > 0) return;
        const ln = parseInt(row.getAttribute('data-line') || '1', 10);
        if (!isNaN(ln)) {
          cursor.line = ln;
          const lineEl = row.querySelector('.ed-line-content') as HTMLElement | null;
          const lines = (textarea.value || '').split('\n');
          const rawLen = (lines[ln - 1] || '').length;
          if (lineEl && typeof lineEl.getBoundingClientRect === 'function' && e.clientX > 0) {
            const rect = lineEl.getBoundingClientRect();
            const relX = Math.max(0, e.clientX - rect.left - 6);
            cursor.col = Math.max(1, Math.min(rawLen + 1, Math.round(relX / 6.6) + 1));
          } else {
            cursor.col = Math.min(cursor.col, rawLen + 1);
          }
          if (posInfo) posInfo.textContent = `Ln ${cursor.line}, Col ${cursor.col}`;
          syncSyntaxView();
        }
      }
    };
  }

  let lastObservedPausedLine: number | null = null;
  let lastObservedBkptKey = '';
  const unsubDebugState = HR_DEBUG_ENGINE.onStateChange(() => {
    const paused = HR_DEBUG_ENGINE.getCurrentLine();
    const bkptKey = HR_DEBUG_ENGINE.getBreakpoints().join(',');
    if (paused !== null) {
      cursor.line = paused;
      cursor.col = 1;
      if (viewMode !== VsViewMode.CodeBehind) switchViewMode(VsViewMode.CodeBehind);
      renderDebuggerLocalsInConsole();
    }
    if (paused !== lastObservedPausedLine || bkptKey !== lastObservedBkptKey) {
      lastObservedPausedLine = paused;
      lastObservedBkptKey = bkptKey;
      syncSyntaxView();
    } else {
      updateDebugBadge();
    }
  });

  if (status) {
    if (!textarea.value || !textarea.value.includes('\n')) {
      textarea.value = SAMPLE_HR_APPS.counter;
    }
    textarea.oninput = () => {
      cursor.syncFromTextareaSelection(textarea);
      if (posInfo) posInfo.textContent = `Ln ${cursor.line}, Col ${cursor.col}`;
      syncSyntaxView();
    };
    const syncRawPos = (): void => {
      cursor.syncFromTextareaSelection(textarea);
      if (posInfo) posInfo.textContent = `Ln ${cursor.line}, Col ${cursor.col}`;
    };
    textarea.onkeyup = syncRawPos;
    textarea.onclick = syncRawPos;
    textarea.onscroll = () => {
      if (rawBackdrop) {
        rawBackdrop.scrollTop = textarea.scrollTop || 0;
        rawBackdrop.scrollLeft = textarea.scrollLeft || 0;
      }
      if (syntaxView && syntaxMode) {
        syntaxView.scrollTop = textarea.scrollTop || 0;
        syntaxView.scrollLeft = textarea.scrollLeft || 0;
      }
    };
    textarea.onkeydown = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key !== 'Enter' && e.key !== ' ' && e.key !== 'Backspace') return;
      const selStart = textarea.selectionStart ?? 0;
      const selEnd = textarea.selectionEnd ?? 0;
      if (selStart !== selEnd) return;
      cursor.syncFromTextareaSelection(textarea);
      const beforeText = textarea.value || '';
      const res = cursor.handleEditKey(e.key, beforeText);
      if (res.handled && res.mutated) {
        e.preventDefault();
        textarea.value = res.updatedText;
        const nextOff = cursor.toCharOffset(res.updatedText);
        if (typeof textarea.setSelectionRange === 'function') {
          textarea.setSelectionRange(nextOff, nextOff);
        }
        diagnosticsMap.delete(cursor.line);
        syncSyntaxView();
      }
    };
    const isHiddenAtBoot =
      hostWinEl &&
      (hostWinEl.getAttribute('data-is-minimized') === 'true' ||
        parseInt(hostWinEl.style?.left || '0', 10) < -1000);
    if (!isHiddenAtBoot) {
      syncSyntaxView();
    } else if (typeof window !== 'undefined') {
      window.__vs6_active_source = textarea.value;
    }
  }

  const bindEdAction = (el: HTMLElement | null, fn: () => void): void => {
    if (!el) return;
    let handledDown = false;
    el.onmousedown = (e?: Event) => { e?.stopPropagation?.(); handledDown = true; fn(); };
    el.onclick = (e?: Event) => { e?.stopPropagation?.(); if (handledDown) { handledDown = false; return; } fn(); };
  };
  bindEdAction(viewFormBtn, () => switchViewMode(VsViewMode.FormDesigner));
  bindEdAction(viewCodeBtn, () => switchViewMode(VsViewMode.CodeBehind));
  bindEdAction(body.querySelector('#vs6-tree-form') as HTMLElement | null, () => {
    const frmText = serializeFormModelToFrm(formModel, 'Form1');
    refreshFormUi('/mnt/exfat/Form1.frm', `Opened UI form C:\\Form1.frm (${frmText.length} bytes, ${formModel.controls.length} controls).`, true);
  });
  bindEdAction(body.querySelector('#vs6-tree-code') as HTMLElement | null, () => {
    if (isUiFormFilePath(currentFilePath)) {
      const codeFile = `${formModel.appId || 'hr_counter'}.hr`;
      setCurrentFilePath(`/mnt/exfat/${codeFile}`);
      updateEditorWindowTitle(body, wm, `${codeFile} - ${IDE_BRAND}`);
    }
    switchViewMode(VsViewMode.CodeBehind);
  });

  const executeCompilation = (andDeploy: boolean, andRun: boolean): void => {
    if (!logLines) return;
    textarea.value = syncFormControlsIntoHrSource(formModel, textarea.value);
    if (typeof window !== 'undefined') window.__vs6_active_source = textarea.value;
    setConsoleTabActive(tabLogs);
    const res = HrCompiler.compile(textarea.value);
    diagnosticsMap.clear();
    if (!res.success && Array.isArray(res.diagnostics)) {
      for (const diag of res.diagnostics) {
        if (diag.line >= 1 && !diagnosticsMap.has(diag.line)) {
          diagnosticsMap.set(diag.line, `[${diag.stage}] ${diag.message}`);
        }
      }
      if (res.diagnostics.length > 0) {
        cursor.line = Math.max(1, res.diagnostics[0].line);
        cursor.col = Math.max(1, res.diagnostics[0].col);
        switchViewMode(VsViewMode.CodeBehind);
      }
    } else {
      syncSyntaxView();
    }

    let logHtml = formatCompilerBuildLogsHtml(res.logs);
    if (res.success && res.package) {
      lastCompiledPkg = res.package;
      const saved = persistEditorPackageToExfat(res.package, textarea.value);
      logHtml += `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};">&#10003; Synced bundle to ExFAT: ${escapeHtmlFast(saved.exfatAppPath)} &amp; ${escapeHtmlFast(saved.appsPath)} (${saved.byteLen} B)</div>`;
    }
    logLines.innerHTML = logHtml;

    if (res.success && res.package && wm) {
      if (andDeploy) {
        logLines.innerHTML += `<div style="color:${VS6_THEME_CONSTANTS.INK_WARN};font-weight:bold;margin-top:3px;">&#9654; Mounting ${escapeHtmlFast(res.package.manifest.name)} onto Desktop &amp; Start Menu...</div>`;
        const installed = HrAppInstaller.installAndLaunch(res.package, wm, true);
        logLines.innerHTML += `<div style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">&#10003; Installed and launched ${escapeHtmlFast(installed.name)}.</div>`;
        wm.notify(`Deployed ${installed.name} to ExFAT, Desktop & Dock!`, 'success', IDE_BRAND);
      } else if (andRun) {
        logLines.innerHTML += `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};font-weight:bold;margin-top:3px;">&#9654; Launching ${escapeHtmlFast(res.package.manifest.name)}...</div>`;
        const launched = HrAppInstaller.installAndLaunch(res.package, wm, true);
        wm.notify(`Running ${launched.name}`, 'info', IDE_BRAND);
      } else {
        wm.notify('Compilation successful! Exported .hrapp to ExFAT.', 'success', IDE_BRAND);
      }
    } else if (!res.success && wm) {
      wm.notify('Compilation failed with errors', 'error', IDE_BRAND);
    }

    if (res.success) {
      logLines.scrollTop = logLines.scrollHeight;
    } else {
      const firstErrEl = logLines.querySelector('.ed-log-error-line') as HTMLElement | null;
      logLines.scrollTop = firstErrEl ? firstErrEl.offsetTop || 0 : 0;
    }
  };

  const runCompilation = (andDeploy: boolean, andRun: boolean = false): void => {
    if (!logLines) return;
    if (andRun && HR_DEBUG_ENGINE.getState() === VsDebugState.PausedAtBreakpoint) {
      HR_DEBUG_ENGINE.continueExecution();
      syncSyntaxView();
      renderDebuggerLocalsInConsole();
      return;
    }
    if (HR_WASM_BACKEND.isRustCompilerLoaded()) {
      executeCompilation(andDeploy, andRun);
    } else {
      void HR_WASM_BACKEND.ensureRustCompilerLoaded().then(() => executeCompilation(andDeploy, andRun));
    }
  };

  const exportToUsbAndHub = (): void =>
    exportEditorPackageToUsbAndHub({
      textarea,
      formModel,
      logLines,
      tabPkg,
      statusLeft,
      wm,
      ideBrand: IDE_BRAND,
      setConsoleTabActive,
      setLastCompiledPkg: pkg => {
        lastCompiledPkg = pkg;
      },
      onCompileFailed: () => runCompilation(false, false),
    });

  const treeUsb = body.querySelector('#vs6-tree-usb') as HTMLElement | null;
  if (usbExportBtn) usbExportBtn.onclick = exportToUsbAndHub;
  if (treeUsb) treeUsb.onclick = exportToUsbAndHub;

  bindEditorDebugToolbar({
    textarea,
    cursor,
    bkptBtn,
    pauseBtn,
    stepOverBtn,
    stepIntoBtn,
    stopBtn,
    statusLeft,
    wm,
    ideBrand: IDE_BRAND,
    switchViewMode,
    syncSyntaxView,
    renderDebuggerLocalsInConsole,
  });

  const completeBtn = body.querySelector('#ed-complete-btn') as HTMLElement | null;
  bindEdAction(completeBtn, () => {
    if (viewMode !== VsViewMode.CodeBehind || !syntaxMode) {
      syntaxMode = true;
      switchViewMode(VsViewMode.CodeBehind);
    }
    autocompleteCtrl.toggle();
  });

  const syncRawModeTransition = (enteringRaw: boolean): void => {
    if (!syntaxView) return;
    if (enteringRaw) {
      const off = cursor.toCharOffset(textarea.value || '');
      textarea.scrollTop = syntaxView.scrollTop || 0;
      if (typeof textarea.setSelectionRange === 'function') {
        textarea.setSelectionRange(off, off);
      }
    } else {
      cursor.syncFromTextareaSelection(textarea);
      syntaxView.scrollTop = textarea.scrollTop || 0;
    }
  };

  if (modeBtn && syntaxView) {
    bindEdAction(modeBtn, () => {
      const enteringRaw = syntaxMode;
      syntaxMode = !syntaxMode;
      syncRawModeTransition(enteringRaw);
      switchViewMode(VsViewMode.CodeBehind);
      if (!syntaxMode && typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof textarea.focus === 'function') textarea.focus();
      if (logLines) {
        setConsoleTabActive(tabLogs);
        logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};">Switched editor to <b>${syntaxMode ? 'Syntax Highlighted Gutter View' : 'Raw Editable Textarea'}</b> mode.</div>`;
      }
    });
    syntaxView.ondblclick = () => {
      syntaxMode = false;
      syncRawModeTransition(true);
      switchViewMode(VsViewMode.CodeBehind);
      if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof textarea.focus === 'function') textarea.focus();
    };
  }

  const runRustFormat = (): void => {
    cursor.pushUndo(textarea.value);
    const fmtRes = HR_WASM_BACKEND.formatSourceViaRust(textarea.value);
    textarea.value = fmtRes.error ? formatHrSource(textarea.value) : fmtRes.formatted;
    switchViewMode(VsViewMode.CodeBehind);
    if (logLines) {
      setConsoleTabActive(tabLogs);
      const engineLabel = fmtRes.usedRustFormatter ? 'Rust AST Formatter' : 'Whitespace Normalizer';
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">&#10003; [${engineLabel}] Formatted HR-Lang source (${textarea.value.split('\n').length} lines).</div>`;
    }
    wm?.notify('Formatted HR-Lang source code', 'info', IDE_BRAND);
  };
  if (formatBtn) formatBtn.onclick = runRustFormat;

  const { toggleFindBar, handleUnfocusedFindKey } = bindEditorFindAndOperatorControls(
    body,
    textarea,
    cursor,
    () => switchViewMode(VsViewMode.CodeBehind),
    q => {
      activeFindQuery = q;
    }
  );

  body.querySelectorAll('.ed-snip-btn').forEach(btn => {
    (btn as HTMLElement).onclick = () => {
      const key = btn.getAttribute('data-snip') || '';
      const snip = HR_CODE_SNIPPETS[key];
      if (snip) {
        cursor.pushUndo(textarea.value);
        textarea.value = (textarea.value || '').trimEnd() + '\n\n' + snip.code;
        cursor.line = textarea.value.split('\n').length - 2;
        cursor.col = 1;
        switchViewMode(VsViewMode.CodeBehind);
        if (logLines) {
          setConsoleTabActive(tabLogs);
          logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_SUCCESS};font-weight:bold;">+ Inserted <b>${escapeHtmlFast(snip.label)}</b> snippet at Line ${cursor.line}.</div>`;
        }
        wm?.notify(`Inserted ${snip.label} at Line ${cursor.line}`, 'info', IDE_BRAND);
      }
    };
  });

  if (templateSelect) {
    templateSelect.onchange = () => {
      const val = templateSelect.value as keyof typeof SAMPLE_HR_APPS;
      if (SAMPLE_HR_APPS[val]) {
        applyOpenedFile(`/mnt/exfat/hr_${val}.hr`, SAMPLE_HR_APPS[val]);
      }
    };
  }

  const openDiskPath = (path: string): void => {
    if (!path) return;
    if (path.toLowerCase().endsWith('.wasm')) {
      applyOpenedFile(path, '');
      return;
    }
    void readEditorDiskFileAsync(path, SAMPLE_HR_APPS).then(loaded => {
      if (loaded === null) {
        if (logLines) {
          setConsoleTabActive(tabLogs);
          logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_ERROR};font-weight:bold;">File not found on disk: ${escapeHtmlFast(path)}</div>`;
        }
        return;
      }
      applyOpenedFile(path, loaded);
    });
  };

  if (exfatSelect) {
    exfatSelect.onchange = () => openDiskPath(exfatSelect.value);
  }

  const { renderImmediateTab, renderWasiTab, unbindConsoleAndRepl } = bindEditorConsoleAndRepl({
    textarea,
    logLines,
    tabLocals,
    tabStack,
    tabLogs,
    tabAst,
    tabPkg,
    tabImmediate,
    tabWasi,
    setConsoleTabActive,
    renderDebuggerLocalsInConsole,
    runCompilation,
    getLastCompiledPkg: () => lastCompiledPkg,
    setLastCompiledPkg: (pkg: HrAppPackage) => {
      lastCompiledPkg = pkg;
    },
  });
  openWasiInConsole = renderWasiTab;

  const bindEditorPress = (el: HTMLElement | null, action: () => void): void => {
    if (!el) return;
    let downMs = 0;
    el.onmousedown = () => {
      downMs = Date.now();
      action();
    };
    el.onclick = () => {
      if (Date.now() - downMs < 350) return;
      action();
    };
  };

  bindEditorPress(compileBtn, () => runCompilation(false, false));
  bindEditorPress(runBtn, () => runCompilation(false, true));
  bindEditorPress(deployBtn, () => runCompilation(true, false));

  const saveFileToPath = (destPath: string): void => {
    if (!logLines) return;
    setCurrentFilePath(destPath);
    const fileName = destPath.split('/').pop() || 'untitled.hr';
    updateEditorWindowTitle(body, wm, `${fileName} - ${IDE_BRAND}`);
    const frmText = serializeFormModelToFrm(formModel, 'Form1');
    const payload = isUiFormFilePath(destPath) ? frmText : textarea.value;
    if (!isUiFormFilePath(destPath) && typeof VFS_INSTANCE !== 'undefined') {
      VFS_INSTANCE.writeFile('/mnt/exfat/Form1.frm', frmText);
    }
    saveEditorBufferToDisk({
      targetSavePath: destPath,
      sourceCode: payload,
      logLines,
      tabLogs,
      setConsoleTabActive,
      wm,
      ideBrand: IDE_BRAND,
    });
    refreshEditorDiskSelect(exfatSelectEl, destPath);
    if (statusLeft) statusLeft.textContent = `Saved ${fileName}`;
  };

  const saveFile = (): void => {
    const targetSavePath =
      body.dataset && body.dataset.filePath ? body.dataset.filePath : currentFilePath;
    saveFileToPath(targetSavePath);
  };

  const closeActiveFile = (): void => {
    const prevPath = currentFilePath;
    const closedPath = '/mnt/exfat/untitled.hr';
    cursor.pushUndo(textarea.value);
    textarea.value = '';
    setCurrentFilePath(closedPath);
    cursor.line = 1;
    cursor.col = 1;
    diagnosticsMap.clear();
    switchViewMode(VsViewMode.CodeBehind);
    updateEditorWindowTitle(body, wm, `untitled.hr - ${IDE_BRAND}`);
    if (statusLeft) statusLeft.textContent = `Closed ${prevPath.split('/').pop() || prevPath}`;
    if (logLines) {
      setConsoleTabActive(tabLogs);
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_MUTED};">Closed <b>${escapeHtmlFast(prevPath)}</b>. Click <b>[Open]</b> (Ctrl+O) to load a file from disk or <b>[New]</b> to start a project.</div>`;
    }
  };

  const showDiskDialog = (mode: 'open' | 'save'): void =>
    openEditorDiskDialog({
      body,
      mode,
      currentPath: currentFilePath,
      onOpenPath: openDiskPath,
      onSavePath: saveFileToPath,
      onDeletedPath: deleted => {
        if (deleted === currentFilePath) closeActiveFile();
        wm?.notify(`Deleted ${deleted}`, 'info', IDE_BRAND);
      },
    });

  if (saveBtn) saveBtn.onclick = saveFile;
  if (openBtn) bindEdAction(openBtn, () => showDiskDialog('open'));
  if (closeFileBtn) bindEdAction(closeFileBtn, closeActiveFile);

  const unbindGlobalKeydown = bindUnfocusedEditorKeydown(body, textarea, cursor, {
    saveFile,
    openFileDialog: () => showDiskDialog('open'),
    closeActiveFile,
    createNewProject: () => newBtn?.click(),
    runCompilation,
    toggleBreakpoint: () => bkptBtn?.click(),
    stepOver: () => stepOverBtn?.click(),
    stepInto: () => stepIntoBtn?.click(),
    toggleFindBar,
    handleUnfocusedFindKey,
    syncSyntaxView,
    clearDiagnosticAtLine: (ln: number) => diagnosticsMap.delete(ln),
    isFormDesignerActive: () => viewMode === VsViewMode.FormDesigner,
    deleteSelectedFormControl: () => designerCtrl.deleteSelectedControl(),
    toggleAutocomplete: () => {
      if (viewMode !== VsViewMode.CodeBehind || !syntaxMode) {
        syntaxMode = true;
        switchViewMode(VsViewMode.CodeBehind);
      }
      autocompleteCtrl.toggle();
    },
    openAutocomplete: () => autocompleteCtrl.open(),
    handleAutocompleteKey: (e: KeyboardEvent) => autocompleteCtrl.handleKey(e),
    refreshAutocomplete: () => autocompleteCtrl.refreshIfOpen(),
    onStatusHint: (msg: string) => {
      if (statusLeft) statusLeft.textContent = msg;
    },
  });

  const createNewProject = (): void => {
    const proj = createNewHrProjectScaffold(IDE_BRAND);
    if (typeof VFS_INSTANCE !== 'undefined') {
      VFS_INSTANCE.writeFile(proj.frmPath, proj.frmContent);
    }
    applyOpenedFile(proj.hrPath, proj.hrContent);
    if (logLines) {
      setConsoleTabActive(tabLogs);
      logLines.innerHTML = `<div style="color:${VS6_THEME_CONSTANTS.INK_INFO};font-weight:bold;">Created project ${escapeHtmlFast(proj.hrPath)} + ${escapeHtmlFast(proj.frmPath)} in Visual Form Designer.</div>`;
    }
    wm?.notify(`Created new project ${proj.hrPath} + ${proj.frmPath}`, 'info', IDE_BRAND);
  };
  if (newBtn) newBtn.onclick = createNewProject;

  const { closeMenuDropdown, unbindMenuEvents } = bindEditorMenuBarDropdown({
    body,
    textarea,
    cursor,
    menuDropdown,
    wm,
    createNewProject,
    openFileDialog: () => showDiskDialog('open'),
    saveFile,
    saveFileAsDialog: () => showDiskDialog('save'),
    closeActiveFile,
    exportToUsbAndHub,
    toggleFindBar,
    showCodeBehind: () => switchViewMode(VsViewMode.CodeBehind),
    showFormDesigner: () => switchViewMode(VsViewMode.FormDesigner),
    toggleRawSyntaxMode: () => modeBtn?.click(),
    openImmediateRepl: () => renderImmediateTab(true),
    openWasiRunner: () => renderWasiTab(),
    runCompilation,
    openAstTab: () => tabAst?.click(),
    openPkgTab: () => tabPkg?.click(),
    runRustFormat,
    toggleBreakpoint: () => bkptBtn?.click(),
    stepOver: () => stepOverBtn?.click(),
    stepInto: () => stepIntoBtn?.click(),
    pauseDebugger: () => pauseBtn?.click(),
    stopDebugger: () => stopBtn?.click(),
    showLocals: renderDebuggerLocalsInConsole,
    showCallStack: () => tabStack?.click(),
    syncSyntaxView,
  });

  const closeWinTarget = hostWinEl || wm?.getWindow(AppId.Editor)?.element || null;
  if (closeWinTarget) {
    WINDOW_CLOSE_HOOKS.set(closeWinTarget, () => {
      if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof document !== 'undefined') {
        const activeEl = document.activeElement as HTMLElement | null;
        if (
          activeEl &&
          activeEl !== document.body &&
          (activeEl === textarea ||
            (typeof closeWinTarget.contains === 'function' && closeWinTarget.contains(activeEl)) ||
            (typeof body.contains === 'function' && body.contains(activeEl))) &&
          typeof activeEl.blur === 'function'
        ) {
          activeEl.blur();
        }
      }
      BOUND_DOM_ELEMENTS.delete(body);
      EDITOR_OPEN_FILE_HOOKS.delete(body);
      EDITOR_OPEN_FILE_HOOKS.delete(closeWinTarget);
      closeMenuDropdown();
      autocompleteCtrl.destroy();
      unbindMenuEvents();
      unbindConsoleAndRepl();
      unsubDebugState();
      if (typeof window === 'undefined' || typeof window.removeEventListener === 'function') {
        unbindGlobalKeydown();
      }
      const findBarEl = body.querySelector('#ed-find-bar') as HTMLElement | null;
      if (findBarEl) findBarEl.style.display = 'none';
      syntaxMode = true;
      switchViewMode(VsViewMode.FormDesigner);
    });
  }
}

if (typeof window !== 'undefined') {
  window.renderEditorHtml = renderEditorHtml;
  window.bindEditorControls = bindEditorControls;
}

export const EditorApp: AppDefinition = {
  id: AppId.Editor,
  name: IDE_BRAND,
  subtitle: IDE_BRAND,
  category: 'Accessories',
  binaryPath: '/bin/editor.elf',
  iconSvg: SVG_ICONS.textDoc || SVG_ICONS.editor,
  windowIconSvg: SVG_ICONS.editor,
  iconBg: 'transparent',
  iconGlow: '#888888',
  defaultWidth: 820,
  defaultHeight: 610,
  startMenuSlot: StartMenuSlot.PinnedLeft,
  startMenuLabel: IDE_BRAND,
  startMenuSublabel: 'HR-Lang & WASI IDE',
  startMenuBold: true,
  desktopShortcut: true,
  desktopShortcutLabel: IDE_BRAND,
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #ffffff; border: 2px solid #00a4ef; border-top: 5px solid #0054e3;"><span style="color:#0054e3;font-family:monospace;font-size:10px;font-weight:bold;">HR</span><span style="display:none;">${SVG_ICONS.editor}</span></div>`,
  cliAliases: ['editor', 'editor.elf', 'textedit', 'edit', 'studio', 'hrcode'],
  fileExtensions: ['frm', 'hr', 'txt', 'ts', 'rs', 'js', 'md', 'json', 'conf', 'ini', 's', 'll'],
  hotkeys: ['F3', 'f3', '3', 'Digit3', 'Numpad3'],
  ctrlAltShortcut: 'n',
  renderStaticHtml: () => renderEditorHtml(SAMPLE_HR_APPS.counter),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) =>
    bindEditorControls(bodyEl, wm),
  launch: (wm, args?: string[]) => {
    if (args && args.length > 0 && args[0] && !editorInitialFile) {
      const path = args[0];
      const hrFs = window.hrOs?.fs;
      const content =
        (hrFs ? hrFs.readFile(path) : null) ||
        EXFAT_SERVICE.readFile(path) ||
        VFS_INSTANCE.readFile(path) ||
        '';
      const existingEd = wm.getWindow(AppId.Editor);
      if (existingEd && existingEd.contentRendered) {
        openFileInEditor(wm, path, String(content));
        return;
      }
      editorInitialFile = { path, content: String(content) };
    }
    const pendingFile = editorInitialFile;
    const existingEdWin = wm.getWindow(AppId.Editor);
    const parkedWinEl =
      existingEdWin?.element ||
      (typeof document !== 'undefined' ? document.getElementById(`win-${AppId.Editor}`) : null);
    const existingBody = parkedWinEl?.querySelector('.window-body') as HTMLElement | null;
    const activeStoredPath = existingBody?.dataset?.filePath;
    const initCode = pendingFile ? pendingFile.content : SAMPLE_HR_APPS.counter;
    const currentFilePath = pendingFile
      ? pendingFile.path
      : activeStoredPath || '/mnt/exfat/hr_counter.hr';
    const initTitle = `${(currentFilePath.split('/').pop() || 'hr_counter.hr')} - ${IDE_BRAND}`;
    editorInitialFile = null;

    const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
    const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
    const edWidth = vw >= 920 ? Math.min(920, vw - 96) : Math.max(668, Math.min(820, vw - 88));
    const edHeight = vh >= 700 ? Math.min(696, vh - 46) : Math.max(510, Math.min(620, vh - 44));
    wm.openWindow({
      id: AppId.Editor,
      appId: AppId.Editor,
      binaryPath: '/bin/editor.elf',
      title: initTitle,
      iconSvg: SVG_ICONS.editor,
      iconBg: 'transparent',
      width: edWidth,
      height: edHeight,
      x: 82,
      y: 8,
      contentRenderer: body => {
        applySolidSurface(body, '#ece9d8');
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';
        if (body.dataset) body.dataset.filePath = currentFilePath;

        if (!body.querySelector('#ed-code')) {
          body.innerHTML = renderEditorHtml(initCode);
        }
        bindEditorControls(body, wm, currentFilePath);
        if (pendingFile) {
          const hook = EDITOR_OPEN_FILE_HOOKS.get(body);
          if (hook) hook(pendingFile.path, pendingFile.content);
        }
      },
    });
  },
};
