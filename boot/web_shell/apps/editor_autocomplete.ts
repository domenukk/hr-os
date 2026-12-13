/**
 * HR-Code 6.0 Context-Aware Autocomplete Engine & Floating Completion Popup
 * =========================================================================
 * Understands HR-Lang code, `app { ... }` manifests, `script:` blocks, possessive
 * `obj's field` member access, active function parameters, local bindings, `cook`
 * signatures, `drip` structs, live `.frm` control IDs (`ui_set_text {{...`), unwired
 * event handlers, fuzzy subsequence matching, match highlighting & `$0` caret placement.
 */

import { applySolidSurface } from '../core/surface';
import { HR_CODE_SNIPPETS, escapeHtmlFast, extractHrOutline } from '../core/hr_syntax';
import { VsFormModel } from '../core/hr_debugger_theme';
import { EditorCursor2DController } from './editor_chrome';
import { HrEditRegionKind, classifyHrEditRegion } from './editor_hr_smart_edit';

export enum AutocompleteKind {
  Keyword = 'kw',
  Type = 'type',
  Api = 'api',
  Control = 'ui',
  Symbol = 'sym',
  Field = 'fld',
  Snippet = 'snip',
}

export interface AutocompleteItem {
  readonly label: string;
  readonly insertText: string;
  readonly kind: AutocompleteKind;
  readonly detail: string;
}

export interface CompletionPrefixInfo {
  readonly prefix: string;
  readonly startCol: number;
  readonly inUiControlId: boolean;
  readonly inPossessiveField: boolean;
  readonly inScriptBlock: boolean;
  readonly inManifestBlock: boolean;
}

const MAX_COMPLETION_ITEMS = 12;
const LINE_HEIGHT_PX = 17;
const SYNTAX_CHAR_WIDTH_PX = 6.6;
const RAW_CHAR_WIDTH_PX = 6.9;
const SYNTAX_GUTTER_OFFSET_PX = 50;
const RAW_PADDING_LEFT_PX = 8;
const RAW_PADDING_TOP_PX = 6;
const POPUP_WIDTH_PX = 312;
const POPUP_MAX_HEIGHT_PX = 212;
const POPUP_ID = 'ed-autocomplete-popup';
const CARET_PLACEHOLDER = '$0';

const KIND_BADGE_COLORS: Readonly<Record<AutocompleteKind, string>> = {
  [AutocompleteKind.Keyword]: '#1d4ed8',
  [AutocompleteKind.Type]: '#be185d',
  [AutocompleteKind.Api]: '#0f766e',
  [AutocompleteKind.Control]: '#0369a1',
  [AutocompleteKind.Symbol]: '#7c3aed',
  [AutocompleteKind.Field]: '#0284c7',
  [AutocompleteKind.Snippet]: '#b45309',
};

const HR_MANIFEST_COMPLETIONS: readonly AutocompleteItem[] = [
  { label: 'form:', insertText: 'form: "Form1.frm",', kind: AutocompleteKind.Keyword, detail: 'link Visual Form (.frm)' },
  { label: 'name:', insertText: 'name: "$0",', kind: AutocompleteKind.Keyword, detail: 'display title' },
  { label: 'subtitle:', insertText: 'subtitle: "$0",', kind: AutocompleteKind.Keyword, detail: 'app subtitle' },
  { label: 'category:', insertText: 'category: "Applications",', kind: AutocompleteKind.Keyword, detail: 'Start Menu category' },
  { label: 'icon_bg:', insertText: 'icon_bg: "#0054e3",', kind: AutocompleteKind.Keyword, detail: 'icon background color' },
  { label: 'width:', insertText: 'width: 460,', kind: AutocompleteKind.Keyword, detail: 'window width (px)' },
  { label: 'height:', insertText: 'height: 320,', kind: AutocompleteKind.Keyword, detail: 'window height (px)' },
  { label: 'permissions:', insertText: 'permissions: ["wasm", "ui", "ipc"],', kind: AutocompleteKind.Keyword, detail: 'sandbox capabilities' },
  { label: 'ui:', insertText: 'ui: `\n    $0\n  `,', kind: AutocompleteKind.Keyword, detail: 'inline HTML template' },
  { label: 'style:', insertText: 'style: `\n    $0\n  `,', kind: AutocompleteKind.Keyword, detail: 'inline CSS rules' },
  { label: 'script:', insertText: 'script: `\n    $0\n  `', kind: AutocompleteKind.Keyword, detail: 'guest JS event bridge' },
  { label: 'backend:', insertText: 'backend: { routes: { "POST /action": "$0" } },', kind: AutocompleteKind.Keyword, detail: 'REST -> WASM routes' },
];

const HR_SCRIPT_SDK_COMPLETIONS: readonly AutocompleteItem[] = [
  { label: 'window.hrOs.ipc.invokeHrCall', insertText: "window.hrOs.ipc.invokeHrCall('$0', 1)", kind: AutocompleteKind.Api, detail: 'call HR WASM (stdout + value)' },
  { label: 'window.hrOs.ipc.invokeHr', insertText: "window.hrOs.ipc.invokeHr('$0', [0])", kind: AutocompleteKind.Api, detail: 'call HR WASM export' },
  { label: 'window.hrOs.ui.notify', insertText: "window.hrOs.ui.notify('$0', 'info')", kind: AutocompleteKind.Api, detail: 'desktop notification' },
  { label: 'window.hrOs.vfs.readFile', insertText: "window.hrOs.vfs.readFile('$0')", kind: AutocompleteKind.Api, detail: 'read app jail file' },
  { label: 'window.hrOs.vfs.writeFile', insertText: "window.hrOs.vfs.writeFile('$0', '{}')", kind: AutocompleteKind.Api, detail: 'write app jail file' },
  { label: 'window.hrOs.vfs.deleteFile', insertText: "window.hrOs.vfs.deleteFile('$0')", kind: AutocompleteKind.Api, detail: 'delete app jail file' },
  { label: 'window.hrOs.audio.playTone', insertText: 'window.hrOs.audio.playTone(440, 120)', kind: AutocompleteKind.Api, detail: 'synth audio tone' },
  { label: 'window.hrOs.api.get', insertText: "window.hrOs.api.get('/api/kernel/status')", kind: AutocompleteKind.Api, detail: 'REST GET via RPC' },
  { label: 'window.hrOs.api.post', insertText: "window.hrOs.api.post('$0', {})", kind: AutocompleteKind.Api, detail: 'REST POST via RPC' },
  { label: 'window.hrOs.system.getStats', insertText: 'window.hrOs.system.getStats()', kind: AutocompleteKind.Api, detail: 'live node telemetry' },
  { label: 'window.hrOs.apps.list', insertText: 'window.hrOs.apps.list()', kind: AutocompleteKind.Api, detail: 'list installed apps' },
  { label: 'window.hrOs.apps.launch', insertText: "window.hrOs.apps.launch('$0')", kind: AutocompleteKind.Api, detail: 'launch another app' },
  { label: 'window.hrOs.bus.publish', insertText: "window.hrOs.bus.publish('$0', {})", kind: AutocompleteKind.Api, detail: 'broadcast IPC event' },
  { label: 'window.hrOs.bus.subscribe', insertText: "window.hrOs.bus.subscribe('$0', (data) => {})", kind: AutocompleteKind.Api, detail: 'listen IPC topic' },
  { label: 'window.hrOs.clipboard.read', insertText: 'window.hrOs.clipboard.read()', kind: AutocompleteKind.Api, detail: 'read host clipboard' },
  { label: 'window.hrOs.clipboard.write', insertText: "window.hrOs.clipboard.write('$0')", kind: AutocompleteKind.Api, detail: 'write host clipboard' },
  { label: 'window.hrOs.shared.list', insertText: 'window.hrOs.shared.list()', kind: AutocompleteKind.Api, detail: 'list /shared files' },
  { label: 'window.hrOs.shared.readFile', insertText: "window.hrOs.shared.readFile('$0')", kind: AutocompleteKind.Api, detail: 'read /shared file' },
  { label: 'window.hrOs.shared.writeFile', insertText: "window.hrOs.shared.writeFile('$0', '{}')", kind: AutocompleteKind.Api, detail: 'write /shared file' },
];

const HR_CODE_COMPLETIONS: readonly AutocompleteItem[] = [
  // Core HR-Lang declarations & control flow
  { label: 'cook', insertText: 'cook $0 |d-_-b arg| ~> d-_-b {uwu}\n  cooked arg >_<\n{owo}', kind: AutocompleteKind.Keyword, detail: 'declare function' },
  { label: 'cooked', insertText: 'cooked $0 >_<', kind: AutocompleteKind.Keyword, detail: 'return value' },
  { label: 'jk', insertText: 'jk d-_-b $0 ~> 0 >_<', kind: AutocompleteKind.Keyword, detail: 'mutable binding' },
  { label: 'fr', insertText: 'fr d-_-b $0 ~> 0 >_<', kind: AutocompleteKind.Keyword, detail: 'immutable binding' },
  { label: 'og', insertText: 'og d-_-b $0 ~> 0 >_<', kind: AutocompleteKind.Keyword, detail: 'constant declaration' },
  { label: 'ngl', insertText: 'ngl {{$0}} >_<', kind: AutocompleteKind.Keyword, detail: 'print to stdout' },
  { label: 'drip', insertText: 'drip $0 {uwu}\n  d-_-b value >_<\n{owo}', kind: AutocompleteKind.Keyword, detail: 'declare struct' },
  { label: 'mood', insertText: 'mood $0 {uwu}\n  Idle >_<\n{owo}', kind: AutocompleteKind.Keyword, detail: 'declare enum' },
  { label: 'aura', insertText: 'aura $0 {uwu}\n{owo}', kind: AutocompleteKind.Keyword, detail: 'declare trait' },
  { label: 'lock_in', insertText: 'lock_in ', kind: AutocompleteKind.Keyword, detail: 'impl block' },
  { label: 'vibe', insertText: 'vibe $0 {uwu}\n  \n{owo}', kind: AutocompleteKind.Keyword, detail: 'if branch' },
  { label: 'hold', insertText: 'hold $0 {uwu}\n  \n{owo}', kind: AutocompleteKind.Keyword, detail: 'else if branch' },
  { label: 'mid', insertText: 'mid {uwu}\n  $0\n{owo}', kind: AutocompleteKind.Keyword, detail: 'else branch' },
  { label: 'vibe_check', insertText: 'vibe_check ', kind: AutocompleteKind.Keyword, detail: 'match expression' },
  { label: 'doomscroll', insertText: 'doomscroll $0 {uwu}\n  \n{owo}', kind: AutocompleteKind.Keyword, detail: 'while loop' },
  { label: 'grind', insertText: 'grind ', kind: AutocompleteKind.Keyword, detail: 'for-in loop' },
  { label: 'yolo', insertText: 'yolo {uwu}\n  $0\n{owo}', kind: AutocompleteKind.Keyword, detail: 'infinite loop' },
  { label: 'dip', insertText: 'dip >_<', kind: AutocompleteKind.Keyword, detail: 'break loop' },
  { label: 'cope', insertText: 'cope {{$0}} >_<', kind: AutocompleteKind.Keyword, detail: 'print stderr' },
  { label: 'bet', insertText: 'bet', kind: AutocompleteKind.Keyword, detail: 'boolean true' },
  { label: 'nope', insertText: 'nope', kind: AutocompleteKind.Keyword, detail: 'boolean false' },
  { label: 'nice', insertText: 'nice ', kind: AutocompleteKind.Keyword, detail: 'Result Ok variant' },
  { label: 'dang', insertText: 'dang ', kind: AutocompleteKind.Keyword, detail: 'Result Err variant' },
  { label: 'yeet', insertText: 'yeet ', kind: AutocompleteKind.Keyword, detail: 'propagate error' },
  { label: 'stan', insertText: 'stan ', kind: AutocompleteKind.Keyword, detail: 'import module' },
  { label: 'lowkey', insertText: 'lowkey ', kind: AutocompleteKind.Keyword, detail: 'default parameter' },
  { label: 'aka', insertText: 'aka ', kind: AutocompleteKind.Keyword, detail: 'type alias' },
  { label: 'me', insertText: 'me', kind: AutocompleteKind.Keyword, detail: 'self receiver' },
  { label: 'my', insertText: 'my ', kind: AutocompleteKind.Keyword, detail: 'self field access' },
  { label: 'Crashout', insertText: 'Crashout', kind: AutocompleteKind.Keyword, detail: 'destructor trait' },
  { label: 'PlotArmor', insertText: 'PlotArmor', kind: AutocompleteKind.Keyword, detail: 'copy/guard trait' },
  // HR-Lang primitive types & block delimiters
  { label: 'd-_-b', insertText: 'd-_-b', kind: AutocompleteKind.Type, detail: 'i32 integer' },
  { label: 'd-__-b', insertText: 'd-__-b', kind: AutocompleteKind.Type, detail: 'i64 integer' },
  { label: '$_$', insertText: '$_$', kind: AutocompleteKind.Type, detail: 'string' },
  { label: "('.')", insertText: "('.')", kind: AutocompleteKind.Type, detail: 'boolean' },
  { label: '[REDACTED]', insertText: '[REDACTED]', kind: AutocompleteKind.Type, detail: 'void / unit' },
  { label: '{uwu}', insertText: '{uwu}', kind: AutocompleteKind.Keyword, detail: 'open block' },
  { label: '{owo}', insertText: '{owo}', kind: AutocompleteKind.Keyword, detail: 'close block' },
  // HR-Lang WASM / UI runtime intrinsics
  { label: 'ui_set_text', insertText: 'ui_set_text {{target-id}} / $0 // >_<', kind: AutocompleteKind.Api, detail: 'update Form control text' },
  { label: 'ui_notify', insertText: 'ui_notify {{$0}} // >_<', kind: AutocompleteKind.Api, detail: 'desktop toast from WASM' },
  { label: 'vfs_sync', insertText: 'vfs_sync {{/mnt/exfat/state.txt}} / $0 // >_<', kind: AutocompleteKind.Api, detail: 'persist value to disk' },
  { label: 'hr_print_i32', insertText: 'hr_print_i32 $0 // >_<', kind: AutocompleteKind.Api, detail: 'print i32 to stdout' },
  { label: 'hr_print_str', insertText: 'hr_print_str {{$0}} // >_<', kind: AutocompleteKind.Api, detail: 'print string to stdout' },
  { label: 'hr_memory_read_u32', insertText: 'hr_memory_read_u32 $0 //', kind: AutocompleteKind.Api, detail: 'read WASM linear memory' },
  { label: 'hr_memory_write_u32', insertText: 'hr_memory_write_u32 $0 / val // >_<', kind: AutocompleteKind.Api, detail: 'write WASM linear memory' },
  { label: 'app', insertText: 'app $0 {\n  name: "My App",\n  form: "Form1.frm",\n  width: 420,\n  height: 300\n}', kind: AutocompleteKind.Keyword, detail: 'declare HR-OS app' },
];

interface AutocompleteSourceCache {
  readonly source: string;
  readonly lines: readonly string[];
  readonly hasBacktick: boolean;
  localVars: readonly string[] | null;
  fnSigs: ReadonlyArray<{ readonly name: string; readonly sig: string }> | null;
  structFields: ReadonlyArray<{ readonly field: string; readonly owner: string }> | null;
}

let acSourceCache: AutocompleteSourceCache | null = null;

function getAcSourceCache(source: string): AutocompleteSourceCache {
  const safe = source || '';
  if (acSourceCache && acSourceCache.source === safe) {
    return acSourceCache;
  }
  const normalized = safe.includes('\r') ? safe.replace(/\r\n/g, '\n') : safe;
  acSourceCache = {
    source: safe,
    lines: normalized.split('\n'),
    hasBacktick: normalized.includes('`'),
    localVars: null,
    fnSigs: null,
    structFields: null,
  };
  return acSourceCache;
}

const HR_SNIPPET_COMPLETIONS: readonly AutocompleteItem[] = Object.entries(HR_CODE_SNIPPETS).map(([key, snip]) => ({
  label: `snip:${key}`,
  insertText: snip.code.trim(),
  kind: AutocompleteKind.Snippet,
  detail: snip.label,
}));

function isInsideScriptBacktick(
  lines: readonly string[],
  hasBacktick: boolean,
  line: number,
  col: number
): boolean {
  if (!hasBacktick) return false;
  const clamped = Math.max(1, Math.min(lines.length, line));
  let curBlock: 'none' | 'script' | 'other' = 'none';
  for (let i = 0; i < clamped; i++) {
    const raw = lines[i] || '';
    const text = i === clamped - 1 ? raw.slice(0, Math.max(0, col - 1)) : raw;
    if (curBlock === 'none') {
      const m = /\b(script|ts|js|client_script|ui|html|template|style|css)\s*:\s*`/.exec(text);
      if (m) {
        const afterOpen = text.slice(m.index + m[0].length);
        if (!afterOpen.includes('`')) {
          curBlock = m[1] === 'script' || m[1] === 'ts' || m[1] === 'js' || m[1] === 'client_script' ? 'script' : 'other';
        }
      }
    } else if (text.includes('`')) {
      curBlock = 'none';
    }
  }
  return curBlock === 'script';
}

export function extractCompletionPrefix(
  source: string,
  line: number,
  col: number
): CompletionPrefixInfo {
  const cache = getAcSourceCache(source);
  const { lines, hasBacktick } = cache;
  const clampedLine = Math.max(1, Math.min(lines.length, line));
  const curLine = lines[clampedLine - 1] || '';
  const endIdx = Math.max(0, Math.min(curLine.length, col - 1));
  const before = curLine.slice(0, endIdx);

  // 1. Inside `ui_set_text {{<id>` -> suggest real Form control IDs!
  const uiIdMatch = /\bui_set_text\s+\{\{([a-zA-Z0-9_-]*)$/.exec(before);
  if (uiIdMatch) {
    return {
      prefix: uiIdMatch[1],
      startCol: endIdx - uiIdMatch[1].length + 1,
      inUiControlId: true,
      inPossessiveField: false,
      inScriptBlock: false,
      inManifestBlock: false,
    };
  }

  // 2. Inside `<obj>'s <field>` -> suggest struct fields from `drip` definitions!
  const possMatch = /[A-Za-z0-9_)]'s\s+([a-zA-Z0-9_]*)$/.exec(before);
  if (possMatch) {
    return {
      prefix: possMatch[1],
      startCol: endIdx - possMatch[1].length + 1,
      inUiControlId: false,
      inPossessiveField: true,
      inScriptBlock: false,
      inManifestBlock: false,
    };
  }

  let startIdx = endIdx;
  while (startIdx > 0 && /[a-zA-Z0-9_.:$\-{[\]]/.test(curLine[startIdx - 1])) {
    startIdx--;
  }
  const region = classifyHrEditRegion(source, clampedLine, col);
  const inScriptBlock = isInsideScriptBacktick(lines, hasBacktick, clampedLine, col);
  return {
    prefix: curLine.slice(startIdx, endIdx),
    startCol: startIdx + 1,
    inUiControlId: false,
    inPossessiveField: false,
    inScriptBlock,
    inManifestBlock: region === HrEditRegionKind.Manifest && !inScriptBlock,
  };
}

function getCachedLocalBufferVars(cache: AutocompleteSourceCache): readonly string[] {
  if (cache.localVars) return cache.localVars;
  const found = new Set<string>();
  const varRe = /^\s*(?:jk|fr|og)\s+(?:(?:d-_-b|d-__-b|\$_\$|\('\.'\)|[A-Za-z_][A-Za-z0-9_]*)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*~>/gm;
  let m: RegExpExecArray | null = null;
  while ((m = varRe.exec(cache.source)) !== null) {
    if (m[1]) found.add(m[1]);
  }
  cache.localVars = Array.from(found);
  return cache.localVars;
}

function extractEnclosingFnParams(lines: readonly string[], line: number): Array<{ name: string; type: string }> {
  const clamped = Math.max(1, Math.min(lines.length, line));
  for (let i = clamped - 1; i >= 0; i--) {
    const ln = lines[i];
    if (i < clamped - 1 && /^\s*\{owo\}\s*$/.test(ln)) break;
    const m = /^\s*(?:pub\s+)?cook\s+[A-Za-z_][A-Za-z0-9_]*\s*\|([^|]*)\|/.exec(ln);
    if (m) {
      const params: Array<{ name: string; type: string }> = [];
      for (const rawPart of m[1].split(',')) {
        const part = rawPart.trim();
        if (!part) continue;
        const toks = part.split(/\s+/);
        if (toks.length >= 2) {
          params.push({ type: toks[0], name: toks[1] });
        } else if (toks.length === 1 && /^[A-Za-z_]/.test(toks[0])) {
          params.push({ type: 'param', name: toks[0] });
        }
      }
      return params;
    }
  }
  return [];
}

function getCachedFunctionSignatures(
  cache: AutocompleteSourceCache
): ReadonlyArray<{ readonly name: string; readonly sig: string }> {
  if (cache.fnSigs) return cache.fnSigs;
  const out: Array<{ name: string; sig: string }> = [];
  const seen = new Set<string>();
  const re = /^\s*(?:pub\s+)?cook\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\|[^|]*\|)?(?:\s*~>\s*([^\s{]+))?/gm;
  let m: RegExpExecArray | null = null;
  while ((m = re.exec(cache.source)) !== null) {
    const name = m[1];
    if (!name || seen.has(name)) continue;
    seen.add(name);
    const params = m[2] ? m[2].trim() : '||';
    const ret = m[3] ? ` ~> ${m[3]}` : '';
    out.push({ name, sig: `${params}${ret}` });
  }
  cache.fnSigs = out;
  return out;
}

function getCachedStructFields(
  cache: AutocompleteSourceCache
): ReadonlyArray<{ readonly field: string; readonly owner: string }> {
  if (cache.structFields) return cache.structFields;
  const out: Array<{ field: string; owner: string }> = [];
  const structRe = /\b(?:pub\s+)?drip\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{uwu\}([\s\S]*?)\{owo\}/g;
  const fieldRe = /(?:d-_-b|d-__-b|\$_\$|\('\.'\)|[A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*>_</g;
  let sm: RegExpExecArray | null = null;
  while ((sm = structRe.exec(cache.source)) !== null) {
    const owner = sm[1];
    const body = sm[2] || '';
    fieldRe.lastIndex = 0;
    let fm: RegExpExecArray | null = null;
    while ((fm = fieldRe.exec(body)) !== null) {
      if (fm[1]) out.push({ field: fm[1], owner });
    }
  }
  cache.structFields = out;
  return out;
}

function isFuzzySubsequence(text: string, needle: string): boolean {
  let ni = 0;
  for (let ti = 0; ti < text.length && ni < needle.length; ti++) {
    if (text[ti] === needle[ni]) ni++;
  }
  return ni === needle.length;
}

function highlightMatchLabel(label: string, needle: string): string {
  if (!needle) return escapeHtmlFast(label);
  const low = label.toLowerCase();
  const idx = low.indexOf(needle);
  if (idx !== -1) {
    return (
      escapeHtmlFast(label.slice(0, idx)) +
      `<span style="text-decoration:underline;font-weight:bold;">${escapeHtmlFast(label.slice(idx, idx + needle.length))}</span>` +
      escapeHtmlFast(label.slice(idx + needle.length))
    );
  }
  let ni = 0;
  let out = '';
  for (let i = 0; i < label.length; i++) {
    const ch = escapeHtmlFast(label[i]);
    if (ni < needle.length && low[i] === needle[ni]) {
      out += `<span style="text-decoration:underline;font-weight:bold;">${ch}</span>`;
      ni++;
    } else {
      out += ch;
    }
  }
  return out;
}

export function queryHrCompletions(
  source: string,
  line: number,
  col: number,
  formModel?: VsFormModel | null
): AutocompleteItem[] {
  const cache = getAcSourceCache(source);
  const info = extractCompletionPrefix(source, line, col);
  const { prefix, inUiControlId, inPossessiveField, inScriptBlock, inManifestBlock } = info;
  const needle = prefix.toLowerCase();

  // 1. Inside `ui_set_text {{...` -> strictly Form control IDs!
  if (inUiControlId) {
    const ctrlItems: AutocompleteItem[] = [];
    if (formModel && Array.isArray(formModel.controls)) {
      for (const ctrl of formModel.controls) {
        if (!ctrl.id) continue;
        if (!needle || ctrl.id.toLowerCase().includes(needle) || ctrl.name.toLowerCase().includes(needle)) {
          ctrlItems.push({
            label: ctrl.id,
            insertText: ctrl.id,
            kind: AutocompleteKind.Control,
            detail: `${ctrl.name} (${ctrl.kind})`,
          });
        }
      }
    }
    if (!needle || 'hr-app-output'.includes(needle)) {
      ctrlItems.push({ label: 'hr-app-output', insertText: 'hr-app-output', kind: AutocompleteKind.Control, detail: 'Form status bar' });
    }
    return ctrlItems.slice(0, MAX_COMPLETION_ITEMS);
  }

  // 2. Inside `obj's ...` -> struct fields in file!
  if (inPossessiveField) {
    const fields = getCachedStructFields(cache);
    const items: AutocompleteItem[] = fields
      .filter(f => !needle || f.field.toLowerCase().includes(needle))
      .map(f => ({ label: f.field, insertText: f.field, kind: AutocompleteKind.Field, detail: `${f.owner} field` }));
    return items.slice(0, MAX_COMPLETION_ITEMS);
  }

  const outline = extractHrOutline(cache.source);
  const fnSigs = getCachedFunctionSignatures(cache);

  const rankItems = (pool: readonly AutocompleteItem[]): AutocompleteItem[] => {
    const seen = new Set<string>();
    const exactPrefix: AutocompleteItem[] = [];
    const ciPrefix: AutocompleteItem[] = [];
    const contains: AutocompleteItem[] = [];
    const fuzzy: AutocompleteItem[] = [];
    for (const item of pool) {
      if (seen.has(item.label)) continue;
      seen.add(item.label);
      const low = item.label.toLowerCase();
      if (!needle) exactPrefix.push(item);
      else if (item.label.startsWith(prefix)) exactPrefix.push(item);
      else if (low.startsWith(needle)) ciPrefix.push(item);
      else if (low.includes(needle) || item.detail.toLowerCase().includes(needle)) contains.push(item);
      else if (needle.length >= 2 && isFuzzySubsequence(low, needle)) fuzzy.push(item);
    }
    return [...exactPrefix, ...ciPrefix, ...contains, ...fuzzy].slice(0, MAX_COMPLETION_ITEMS);
  };

  // 3. Inside `app { ... }` manifest header
  if (inManifestBlock) {
    return rankItems(HR_MANIFEST_COMPLETIONS);
  }

  // 4. Inside `script: \`...\`` block -> live DOM IDs + WASM handlers + Guest SDK!
  if (inScriptBlock) {
    const scriptDynamic: AutocompleteItem[] = [];
    if (formModel && Array.isArray(formModel.controls)) {
      for (const c of formModel.controls) {
        if (!c.id) continue;
        scriptDynamic.push({
          label: `document.getElementById('${c.id}')`,
          insertText: `document.getElementById('${c.id}')`,
          kind: AutocompleteKind.Control,
          detail: `${c.name} (${c.kind})`,
        });
      }
    }
    for (const fn of fnSigs) {
      scriptDynamic.push({
        label: `invokeHrCall('${fn.name}')`,
        insertText: `window.hrOs.ipc.invokeHrCall('${fn.name}', $0)`,
        kind: AutocompleteKind.Symbol,
        detail: `call cook ${fn.name} ${fn.sig}`,
      });
    }
    return rankItems([...scriptDynamic, ...HR_SCRIPT_SDK_COMPLETIONS]);
  }

  // 5. Active HR-Lang code: params -> locals -> file functions -> structs -> form UI links -> intrinsics -> keywords
  const dynamicItems: AutocompleteItem[] = [];
  for (const p of extractEnclosingFnParams(cache.lines, line)) {
    dynamicItems.push({ label: p.name, insertText: p.name, kind: AutocompleteKind.Symbol, detail: `param (${p.type})` });
  }
  for (const varName of getCachedLocalBufferVars(cache)) {
    dynamicItems.push({ label: varName, insertText: varName, kind: AutocompleteKind.Symbol, detail: 'var in file' });
  }
  for (const fn of fnSigs) {
    dynamicItems.push({ label: fn.name, insertText: fn.name, kind: AutocompleteKind.Symbol, detail: fn.sig });
  }
  for (const stName of outline.structs) {
    dynamicItems.push({ label: stName, insertText: stName, kind: AutocompleteKind.Symbol, detail: 'drip struct' });
  }

  const formItems: AutocompleteItem[] = [];
  let firstDisplayId = 'target-id';
  if (formModel && Array.isArray(formModel.controls)) {
    const preferredDisplay = formModel.controls.find(c => c.kind === 'counter' || c.kind === 'label' || c.kind === 'progress');
    if (preferredDisplay?.id) firstDisplayId = preferredDisplay.id;
    else if (formModel.controls[0]?.id) firstDisplayId = formModel.controls[0].id;
    for (const ctrl of formModel.controls) {
      if (ctrl.hrHandlerName && !outline.functions.includes(ctrl.hrHandlerName)) {
        formItems.push({
          label: ctrl.hrHandlerName,
          insertText: `cook ${ctrl.hrHandlerName} |d-_-b arg| ~> d-_-b {uwu}\n  $0\n  cooked arg >_<\n{owo}`,
          kind: AutocompleteKind.Control,
          detail: `wire ${ctrl.name} handler`,
        });
      }
      if (ctrl.id) {
        formItems.push({
          label: `{{${ctrl.id}}}`,
          insertText: `{{${ctrl.id}}}`,
          kind: AutocompleteKind.Control,
          detail: `${ctrl.name} (${ctrl.kind})`,
        });
      }
    }
  }

  const staticItems: readonly AutocompleteItem[] =
    firstDisplayId !== 'target-id'
      ? HR_CODE_COMPLETIONS.map(item =>
          item.label === 'ui_set_text'
            ? { ...item, insertText: `ui_set_text {{${firstDisplayId}}} / $0 // >_<` }
            : item
        )
      : HR_CODE_COMPLETIONS;

  return rankItems([
    ...dynamicItems,
    ...formItems,
    ...staticItems,
    ...HR_MANIFEST_COMPLETIONS,
    ...HR_SCRIPT_SDK_COMPLETIONS,
    ...HR_SNIPPET_COMPLETIONS,
  ]);
}

export interface EditorAutocompleteController {
  open: () => void;
  close: () => void;
  toggle: () => void;
  isOpen: () => boolean;
  refreshIfOpen: () => void;
  autoTriggerAfterType: (typedKey?: string) => void;
  handleKey: (e: KeyboardEvent) => boolean;
  acceptSelected: () => boolean;
  destroy: () => void;
}

export function createEditorAutocompleteController(opts: {
  syntaxView: HTMLElement | null;
  textarea: HTMLTextAreaElement;
  cursor: EditorCursor2DController;
  isSyntaxMode: () => boolean;
  isCodeBehind: () => boolean;
  getFormModel?: () => VsFormModel | null;
  syncSyntaxView: () => void;
  onStatusHint?: (msg: string) => void;
}): EditorAutocompleteController {
  let openState = false;
  let items: AutocompleteItem[] = [];
  let selectedIdx = 0;
  let popupEl: HTMLElement | null = null;
  let openedOnLine = -1;
  let lastMouseX = -1;
  let lastMouseY = -1;

  const syncCursorIfRaw = (): void => {
    if (!opts.isSyntaxMode()) opts.cursor.syncFromTextareaSelection(opts.textarea);
  };

  const ensurePopup = (): HTMLElement | null => {
    const host = opts.syntaxView?.parentElement || opts.textarea.parentElement;
    if (!host || typeof document === 'undefined') return null;
    if (popupEl && popupEl.parentNode === host) return popupEl;
    const existing = host.querySelector(`#${POPUP_ID}`) as HTMLElement | null;
    if (existing) { popupEl = existing; return popupEl; }
    const el = document.createElement('div');
    el.id = POPUP_ID;
    el.style.cssText =
      `position:absolute;display:none;width:${POPUP_WIDTH_PX}px;max-height:${POPUP_MAX_HEIGHT_PX}px;` +
      `overflow-y:auto;background-color:#ffffff;border:1px solid #0054e3;z-index:45;` +
      `box-shadow:0 3px 10px rgba(15,23,42,0.22);` +
      `font-family:DejaVu Sans Mono,monospace;font-size:10px;box-sizing:border-box;padding:2px;`;
    applySolidSurface(el, '#ffffff');
    host.appendChild(el);
    popupEl = el;
    return popupEl;
  };

  const close = (): void => {
    openState = false;
    items = [];
    selectedIdx = 0;
    openedOnLine = -1;
    lastMouseX = -1;
    lastMouseY = -1;
    if (popupEl) {
      popupEl.style.display = 'none';
      popupEl.innerHTML = '';
    }
  };

  const acceptAt = (index: number): boolean => {
    const chosen = items[index];
    if (!chosen) return false;
    syncCursorIfRaw();
    const source = opts.textarea.value || '';
    const { startCol } = extractCompletionPrefix(source, opts.cursor.line, opts.cursor.col);
    const lines = source.replace(/\r\n/g, '\n').split('\n');
    opts.cursor.clampToSource(source);
    const insertStartLine = opts.cursor.line;
    const curLine = lines[insertStartLine - 1] || '';
    const withoutPrefix = curLine.slice(0, startCol - 1) + curLine.slice(opts.cursor.col - 1);
    opts.cursor.pushUndo(source);
    lines[insertStartLine - 1] = withoutPrefix;
    opts.cursor.col = startCol;
    const baseText = lines.join('\n');

    const rawInsert = chosen.insertText;
    const placeholderIdx = rawInsert.indexOf(CARET_PLACEHOLDER);
    const cleanInsert = placeholderIdx !== -1
      ? rawInsert.slice(0, placeholderIdx) + rawInsert.slice(placeholderIdx + CARET_PLACEHOLDER.length)
      : rawInsert;
    const updated = opts.cursor.insertText(baseText, cleanInsert);
    if (placeholderIdx !== -1) {
      const beforeCaret = rawInsert.slice(0, placeholderIdx).split('\n');
      opts.cursor.line = insertStartLine + beforeCaret.length - 1;
      opts.cursor.col =
        beforeCaret.length === 1
          ? startCol + beforeCaret[0].length
          : beforeCaret[beforeCaret.length - 1].length + 1;
    }
    opts.textarea.value = updated;
    if (!opts.isSyntaxMode()) {
      const nextOff = opts.cursor.toCharOffset(updated);
      if (typeof opts.textarea.setSelectionRange === 'function') {
        opts.textarea.setSelectionRange(nextOff, nextOff);
      }
      if (typeof opts.textarea.focus === 'function') opts.textarea.focus();
    }
    close();
    opts.syncSyntaxView();
    opts.onStatusHint?.(`Completed ${chosen.label}`);
    return true;
  };

  const renderPopup = (): void => {
    const el = ensurePopup();
    if (!el || !openState || items.length === 0) {
      if (el) el.style.display = 'none';
      return;
    }
    const isSyn = opts.isSyntaxMode();
    const scrollTop = isSyn ? (opts.syntaxView?.scrollTop || 0) : (opts.textarea.scrollTop || 0);
    const scrollLeft = isSyn ? (opts.syntaxView?.scrollLeft || 0) : (opts.textarea.scrollLeft || 0);
    const hostEl = el.parentElement;
    const hostH = hostEl?.clientHeight || opts.syntaxView?.clientHeight || 240;
    const hostW = hostEl?.clientWidth || opts.syntaxView?.clientWidth || 380;
    const { prefix, startCol } = extractCompletionPrefix(opts.textarea.value || '', opts.cursor.line, opts.cursor.col);
    const needle = prefix.toLowerCase();
    const topOffset = isSyn ? 0 : RAW_PADDING_TOP_PX;
    const rawTop = topOffset + (opts.cursor.line - 1) * LINE_HEIGHT_PX - scrollTop + LINE_HEIGHT_PX + 2;
    const estH = Math.min(POPUP_MAX_HEIGHT_PX, items.length * 18 + 24);
    const topPx = rawTop + estH > hostH ? Math.max(4, rawTop - estH - LINE_HEIGHT_PX - 2) : Math.max(4, rawTop);
    const leftBase = isSyn ? SYNTAX_GUTTER_OFFSET_PX : RAW_PADDING_LEFT_PX;
    const charW = isSyn ? SYNTAX_CHAR_WIDTH_PX : RAW_CHAR_WIDTH_PX;
    const rawLeft = leftBase + Math.max(0, startCol - 1) * charW - scrollLeft;
    const minLeft = isSyn ? 46 : 6;
    const leftPx = Math.max(minLeft, Math.min(Math.max(minLeft, hostW - POPUP_WIDTH_PX - 18), Math.round(rawLeft)));

    el.style.top = `${topPx}px`;
    el.style.left = `${leftPx}px`;
    el.style.display = 'block';
    applySolidSurface(el, '#ffffff');
    el.innerHTML = '';

    let activeRowEl: HTMLElement | null = null;
    items.forEach((item, idx) => {
      const row = document.createElement('div');
      const active = idx === selectedIdx;
      const bg = active ? '#316ac5' : '#ffffff';
      const fg = active ? '#ffffff' : '#0f172a';
      const detailFg = active ? '#dbeafe' : '#64748b';
      const badgeBg = active ? '#1d4ed8' : KIND_BADGE_COLORS[item.kind];
      row.setAttribute('data-ac-idx', String(idx));
      row.style.cssText =
        `display:flex;align-items:center;justify-content:space-between;gap:6px;padding:2px 5px;line-height:1.4;` +
        `cursor:pointer;white-space:nowrap;overflow:hidden;background-color:${bg};color:${fg};`;
      applySolidSurface(row, bg);
      row.innerHTML =
        `<span style="display:inline-flex;align-items:center;gap:4px;overflow:hidden;text-overflow:ellipsis;">` +
          `<span style="background-color:${badgeBg};color:#ffffff;font-size:8px;padding:0 3px;font-weight:bold;min-width:22px;text-align:center;">${escapeHtmlFast(item.kind)}</span>` +
          `<span style="font-weight:${active ? 'bold' : 'normal'};">${highlightMatchLabel(item.label, needle)}</span>` +
        `</span>` +
        `<span style="font-size:8.5px;color:${detailFg};flex-shrink:0;">${escapeHtmlFast(item.detail)}</span>`;
      row.onmousemove = evt => {
        if (lastMouseX === -1 && lastMouseY === -1) { lastMouseX = evt.clientX; lastMouseY = evt.clientY; return; }
        if (evt.clientX === lastMouseX && evt.clientY === lastMouseY) return;
        lastMouseX = evt.clientX; lastMouseY = evt.clientY;
        if (selectedIdx !== idx) { selectedIdx = idx; renderPopup(); }
      };
      row.onmousedown = evt => { evt.preventDefault(); evt.stopPropagation(); acceptAt(idx); };
      el.appendChild(row);
      if (active) activeRowEl = row;
    });

    const footer = document.createElement('div');
    footer.style.cssText =
      'border-top:1px solid #cbd5e1;margin-top:2px;padding:2px 5px 1px 5px;font-size:8px;color:#475569;background-color:#f8fafc;display:flex;justify-content:space-between;';
    footer.textContent = 'Tab / Enter: accept';
    const rightHint = document.createElement('span');
    rightHint.textContent = 'Esc: close';
    footer.appendChild(rightHint);
    el.appendChild(footer);
    if (activeRowEl && typeof (activeRowEl as HTMLElement).scrollIntoView === 'function') {
      (activeRowEl as HTMLElement).scrollIntoView({ block: 'nearest' });
    }
  };

  const open = (): void => {
    if (!opts.isCodeBehind()) { close(); return; }
    syncCursorIfRaw();
    items = queryHrCompletions(opts.textarea.value || '', opts.cursor.line, opts.cursor.col, opts.getFormModel?.() ?? null);
    if (items.length === 0) { close(); return; }
    openState = true;
    openedOnLine = opts.cursor.line;
    selectedIdx = Math.min(selectedIdx, items.length - 1);
    renderPopup();
  };

  const toggle = (): void => { if (openState) close(); else open(); };

  const refreshIfOpen = (): void => {
    if (!openState) return;
    syncCursorIfRaw();
    if (!opts.isCodeBehind() || (openedOnLine !== -1 && opts.cursor.line !== openedOnLine)) { close(); return; }
    items = queryHrCompletions(opts.textarea.value || '', opts.cursor.line, opts.cursor.col, opts.getFormModel?.() ?? null);
    if (items.length === 0) { close(); return; }
    selectedIdx = Math.min(selectedIdx, items.length - 1);
    renderPopup();
  };

  const autoTriggerAfterType = (typedKey?: string): void => {
    if (!opts.isCodeBehind()) { close(); return; }
    syncCursorIfRaw();
    const source = opts.textarea.value || '';
    const info = extractCompletionPrefix(source, opts.cursor.line, opts.cursor.col);
    if (
      !info.inPossessiveField &&
      (typedKey === ' ' || typedKey === 'Enter' || typedKey === ';' || typedKey === ')' || typedKey === '>')
    ) {
      close();
      return;
    }
    const shouldAutoOpen =
      info.inUiControlId ||
      info.inPossessiveField ||
      info.prefix.length >= 2 ||
      (info.prefix.endsWith('.') && info.prefix.length >= 2) ||
      info.prefix === '{u' ||
      info.prefix === '{o' ||
      info.prefix === '$_' ||
      info.prefix === 'd-';
    if (!shouldAutoOpen) { close(); return; }
    const nextItems = queryHrCompletions(source, opts.cursor.line, opts.cursor.col, opts.getFormModel?.() ?? null);
    if (nextItems.length === 0) { close(); return; }
    if (
      !info.inUiControlId &&
      !info.inPossessiveField &&
      nextItems.length === 1 &&
      nextItems[0].label.toLowerCase() === info.prefix.toLowerCase()
    ) {
      close();
      return;
    }
    items = nextItems;
    openState = true;
    openedOnLine = opts.cursor.line;
    selectedIdx = 0;
    renderPopup();
  };

  const handleKey = (e: KeyboardEvent): boolean => {
    if (!openState || items.length === 0) return false;
    if (e.key === 'ArrowDown') {
      e.preventDefault(); e.stopPropagation();
      selectedIdx = (selectedIdx + 1) % items.length;
      renderPopup();
      return true;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault(); e.stopPropagation();
      selectedIdx = (selectedIdx - 1 + items.length) % items.length;
      renderPopup();
      return true;
    }
    if (e.key === 'Enter' || e.key === 'Tab') {
      e.preventDefault(); e.stopPropagation();
      return acceptAt(selectedIdx);
    }
    if (e.key === 'Escape' || e.key === 'Esc') {
      e.preventDefault(); e.stopPropagation();
      close();
      return true;
    }
    return false;
  };

  const onDocMouseDown = (ev: MouseEvent): void => {
    if (!openState || !popupEl) return;
    const t = ev.target as Node | null;
    if (t && (popupEl.contains(t) || (t as HTMLElement).id === 'ed-complete-btn')) return;
    close();
  };
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('mousedown', onDocMouseDown);
  }

  return {
    open,
    close,
    toggle,
    isOpen: () => openState,
    refreshIfOpen,
    autoTriggerAfterType,
    handleKey,
    acceptSelected: () => acceptAt(selectedIdx),
    destroy: () => {
      close();
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('mousedown', onDocMouseDown);
      }
      if (popupEl && popupEl.parentNode && typeof popupEl.parentNode.removeChild === 'function') {
        popupEl.parentNode.removeChild(popupEl);
      }
      popupEl = null;
    },
  };
}
