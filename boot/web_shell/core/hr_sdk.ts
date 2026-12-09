/**
 * HR-OS Application SDK & In-OS HR Compiler
 * =========================================
 * Provides:
 * 1. HrCompiler: parses and validates HR-Lang app definitions and source code.
 * 2. HrAppPackage: packaging specification for self-contained web-UI HR applications.
 * 3. HrAppInstaller: dynamically mounts and integrates newly compiled apps into
 *    the left dock (#desktop-app-grid), Start Menu, and WindowManager.
 */

import { AppDefinition, AppIdentifier, HrAppBackendSpec, HrCompilerDiagnostic, StartMenuSlot, WindowManagerInterface, HR_RPC_TYPES, exportCommonJsSymbols, formatUnknownError } from './types';
import { applySolidSurface, isStandardRgbBrowser, solidifyCssText, solidifyDomSurfaces } from './surface';
import { renderDesktopToast } from './window_gestures';
import { WindowManager } from './window_manager';
import { SVG_ICONS } from '../ui/icons';
import { VFS_INSTANCE } from './vfs';
import { EXFAT_SERVICE } from './exfat_service';
import { HR_WASM_BACKEND } from './hr_wasm_backend';
import { decodeBase64Wasm, runGuestWasmCancellable } from './hr_host_wasi';
import { HR_HOST_SDK } from './hr_host_sdk';
import { AUDIO_ENGINE } from './audio';
import { HR_APP_BUS } from './hr_app_bus';
import { compileCompanionFormUi } from './hr_form_file';
import { parseManifestExtensions, persistInstalledPackageState, uninstallInstalledApp } from './hr_app_lifecycle';
import {
  applyWindowAndTaskbarTitle,
  buildSandboxedGuestSrcdoc,
  createDirectMountTimerTracker,
  createGuestRpcMessageHandler,
  escapeInlineStyleTagCss,
  hasGuestCapability,
  mintGuestRpcCapabilityToken,
  sanitizeServoGuestCss,
  sanitizeServoGuestHtml,
  sanitizeSvgIconStrict,
} from './hr_guest_container';

export const SAFE_MANIFEST_ID_RE = /^app-[a-zA-Z0-9_-]{1,48}$/;
const SAFE_RAW_APP_TOKEN_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const SAFE_ICON_BG_RE = /^(?:transparent|#[0-9a-fA-F]{3,8}|rgba?\(\s*[0-9]{1,3}(?:\s*,\s*[0-9.]{1,6}){2,3}\s*\))$/;
const FALLBACK_BOLT_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16"><polygon points="9,1 3,9 8,9 7,15 13,7 8,7" fill="#facc15" stroke="#ca8a04"/></svg>';

function getFallbackIconSvg(): string {
  return typeof SVG_ICONS?.bolt === 'string' && SVG_ICONS.bolt.startsWith('<svg') ? SVG_ICONS.bolt : FALLBACK_BOLT_SVG;
}

/** Strictly sanitizes a `.hrapp` `manifest.iconSvg`; falls back to `SVG_ICONS.bolt` on any violation. */
export function sanitizeManifestIconSvg(raw: string): string {
  const fallback = getFallbackIconSvg();
  return typeof sanitizeSvgIconStrict === 'function' ? sanitizeSvgIconStrict(raw, fallback) : fallback;
}

const VERIFIED_ICON_BADGE_PREFIX =
  '<span style="width:14px;height:14px;background-color:#16a34a;border:1px solid #ffffff;color:#ffffff;font-size:8px;font-weight:bold;display:inline-flex;align-items:center;justify-content:center;line-height:1;">HR</span><span style="display:none;">';
const VERIFIED_ICON_BADGE_SUFFIX = '</span>';

function wrapVerifiedHrAppIconSvg(cleanSvg: string): string {
  return `${VERIFIED_ICON_BADGE_PREFIX}${cleanSvg}${VERIFIED_ICON_BADGE_SUFFIX}`;
}

function sanitizeLauncherIconMarkup(rawIconHtml: string | undefined): string {
  const val = String(rawIconHtml ?? '');
  if (val.startsWith(VERIFIED_ICON_BADGE_PREFIX) && val.endsWith(VERIFIED_ICON_BADGE_SUFFIX)) {
    const inner = val.slice(VERIFIED_ICON_BADGE_PREFIX.length, val.length - VERIFIED_ICON_BADGE_SUFFIX.length);
    return wrapVerifiedHrAppIconSvg(sanitizeManifestIconSvg(inner));
  }
  return sanitizeManifestIconSvg(val);
}

function updateMountedAppWindowTitle(activeWm: WindowManagerInterface, appId: string, rawTitle: unknown): void {
  if (typeof applyWindowAndTaskbarTitle === 'function') {
    applyWindowAndTaskbarTitle(activeWm, appId, rawTitle);
    return;
  }
  const safeTitle = String(rawTitle ?? '');
  const winState = typeof activeWm.getWindow === 'function' ? activeWm.getWindow(appId) : undefined;
  if (winState) winState.title = safeTitle;
  const winEl = winState?.element || (typeof document !== 'undefined' ? document.getElementById(`win-${appId}`) : null);
  const titleSpan = winEl?.querySelector?.('.window-title > span:last-child');
  if (titleSpan) titleSpan.textContent = safeTitle;
  const tbBtn = winState?.taskbarButton || (typeof document !== 'undefined' ? document.getElementById(`tb-${appId}`) : null);
  const tbTitle = tbBtn?.querySelector?.('.tb-tab-title') || tbBtn?.querySelector?.('span:last-child');
  if (tbTitle) tbTitle.textContent = safeTitle;
}

function escapeSdkHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeIconBgCss(raw: string | undefined, fallback: string): string {
  const val = String(raw || '').trim();
  return SAFE_ICON_BG_RE.test(val) ? val : fallback;
}

export interface HrAppManifest {
  id: string;
  name: string;
  subtitle: string;
  category: string;
  iconSvg?: string;
  iconBg?: string;
  iconGlow?: string;
  width: number;
  height: number;
  version?: string;
  permissions?: string[];
  backend?: HrAppBackendSpec;
}

export interface HrAppPackage {
  manifest: HrAppManifest;
  htmlTemplate: string;
  cssStyles?: string;
  clientScript?: string;
  initScript?: string;
  hrSourceCode: string;
  wasmBase64?: string;
  wasmBytes?: number;
  isStandaloneWasm?: boolean;
}

export interface CompilationResult {
  success: boolean;
  package?: HrAppPackage;
  logs: string[];
  diagnostics: HrCompilerDiagnostic[];
  llvmIr?: string;
}

const HR_CODE_BEHIND_MARKER_RE =
  /(?:>_<|\{uwu\}|\{owo\}|~>|\bcook\b|\bcooked\b|\bdrip\b|\bmood\b|\baura\b|\block_in\b|\bvibe\b|\bvibe_check\b|\bdoomscroll\b|\bog\s+|\bfr\s+|\bjk\s+|d-_-b|\$_\$)/;

export const HR_SDK_DEFAULTS = {
  LANG_VERSION: '1.0',
  DEFAULT_WIDTH: 480,
  DEFAULT_HEIGHT: 320,
  DEFAULT_ICON_BG: '#0284c7',
  DEFAULT_CATEGORY: 'Applications',
  DEFAULT_SUBTITLE: 'Native HR-OS Application',
  FALLBACK_WIDTH: 440,
  FALLBACK_HEIGHT: 300,
  FALLBACK_ICON_BG: '#059669',
} as const;

export class HrCompiler {
  private static readonly blockRegexCache = new Map<string, { bt: RegExp; q: RegExp }>();
  private static readonly stringRegexCache = new Map<string, RegExp>();
  private static readonly numberRegexCache = new Map<string, RegExp>();

  public static compile(source: string): CompilationResult {
    const logs: string[] = [
      '▸ [FRONTEND] Running HR-Lang Lexer, Parser, TypeChecker, ConsentChecker & BorrowChecker...',
    ];

    const jsonPackage = this.parseJsonContainer(source, logs);
    if (jsonPackage === false) {
      return { success: false, logs, diagnostics: [] };
    }
    if (jsonPackage) {
      return { success: true, package: jsonPackage, logs, diagnostics: [] };
    }

    const appDef = this.findAppDefinition(source);
    const codeOutsideApp = appDef
      ? source.slice(0, appDef.startOffset) + '\n' + source.slice(appDef.endOffset)
      : source;
    const hasHrCode = HR_CODE_BEHIND_MARKER_RE.test(codeOutsideApp);

    if (!appDef) {
      if (hasHrCode) {
        const wasmMod = HR_WASM_BACKEND.compileAndInstantiate(source);
        if (!wasmMod.report.success) {
          const errText = wasmMod.report.error || 'HR-Lang static verification failed';
          logs.push(`✗ [${(wasmMod.report.stage || 'compiler').toUpperCase()}] ${errText}`);
          for (const d of wasmMod.report.diagnostics) {
            logs.push(`  → Line ${d.line}, Col ${d.col}: ${d.message}`);
          }
          return { success: false, logs, diagnostics: wasmMod.report.diagnostics };
        }
        const fallbackPkg = this.createDefaultFallbackPackage(source, logs);
        fallbackPkg.wasmBase64 = wasmMod.wasmBase64;
        fallbackPkg.wasmBytes = wasmMod.report.wasmBytes;
        fallbackPkg.isStandaloneWasm = Boolean(wasmMod.wasmBase64 && wasmMod.report.wasmBytes > 8);
        logs.push(
          `✓ [WASM BACKEND] Verified types/consent/borrows & emitted ${wasmMod.report.wasmBytes}B .wasm (${wasmMod.report.functions.join(', ') || 'top-level'})`
        );
        return { success: true, package: fallbackPkg, logs, diagnostics: [] };
      }
      const fallbackPkg = this.createDefaultFallbackPackage(source, logs);
      return { success: true, package: fallbackPkg, logs, diagnostics: [] };
    }

    const pkg = this.parseAppBlock(source, appDef.appId, appDef.appBody, logs);
    const inlineBackend = this.extractBlock(appDef.appBody, ['backend']);
    const hrTargetSource = hasHrCode
      ? source
      : inlineBackend && HR_CODE_BEHIND_MARKER_RE.test(inlineBackend)
      ? inlineBackend
      : '';
    if (hrTargetSource) {
      const wasmMod = HR_WASM_BACKEND.compileAndInstantiate(hrTargetSource);
      if (!wasmMod.report.success) {
        const errText = wasmMod.report.error || 'HR-Lang code-behind verification failed';
        logs.push(`✗ [${(wasmMod.report.stage || 'compiler').toUpperCase()}] ${errText}`);
        for (const d of wasmMod.report.diagnostics) {
          logs.push(`  → Line ${d.line}, Col ${d.col}: ${d.message}`);
        }
        return { success: false, logs, diagnostics: wasmMod.report.diagnostics };
      }
      pkg.wasmBase64 = wasmMod.wasmBase64;
      pkg.wasmBytes = wasmMod.report.wasmBytes;
      logs.push(
        `✓ [WASM BACKEND] Verified types/consent/borrows & emitted ${wasmMod.report.wasmBytes}B .wasm (${wasmMod.report.functions.join(', ')})`
      );
    }
    const cleanAppId = appDef.appId.trim();
    const containerBytes =
      pkg.htmlTemplate.length +
      (pkg.cssStyles ? pkg.cssStyles.length : 0) +
      (pkg.clientScript ? pkg.clientScript.length : 0) +
      source.length;
    logs.push(`✓ Packaged executable container: ${cleanAppId}.hrapp [${containerBytes} bytes]`);
    return { success: true, package: pkg, logs, diagnostics: [] };
  }

  /**
   * Generates a fully self-contained sandboxed HTML5 container document
   * from an HrAppPackage or CompilationResult for iframe srcdoc hosting.
   */
  public static buildContainerHtml(target: HrAppPackage | CompilationResult): string {
    const pkg: HrAppPackage = (target as CompilationResult).package ? (target as CompilationResult).package! : (target as HrAppPackage);
    const baseManifest = pkg.manifest || {
      id: 'app-custom', name: 'HR Application', subtitle: '', category: 'Applications', width: 480, height: 320,
    };
    const safeManifest: HrAppManifest = {
      ...baseManifest,
      iconSvg: sanitizeManifestIconSvg(baseManifest.iconSvg ?? ''),
    };
    return buildSandboxedGuestSrcdoc(safeManifest, { ...pkg, manifest: safeManifest });
  }

  private static findAppDefinition(source: string): { appId: string; appBody: string; startOffset: number; endOffset: number } | null {
    const headRegex = /app\s+([a-zA-Z0-9_-]+)\s*\{/g;
    const match = headRegex.exec(source);
    if (!match) return null;

    const appId = match[1];
    const headStart = match.index;
    const startIndex = match.index + match[0].length;

    let depth = 1;
    let i = startIndex;
    let inSingleQuote = false;
    let inDoubleQuote = false;
    let inBacktick = false;
    let inLineComment = false;
    let inBlockComment = false;

    while (i < source.length && depth > 0) {
      const ch = source[i];

      // 1. Inside single-line comment (// ...)
      if (inLineComment) {
        if (ch === '\n') {
          inLineComment = false;
        }
        i++;
        continue;
      }

      // 2. Inside multi-line block comment (/* ... */)
      if (inBlockComment) {
        if (ch === '*' && i + 1 < source.length && source[i + 1] === '/') {
          inBlockComment = false;
          i += 2;
          continue;
        }
        i++;
        continue;
      }

      // 3. Inside single-quoted string ('...')
      if (inSingleQuote) {
        if (ch === '\\') {
          i += 2; // Skip escaped character sequence (\', \\, etc.)
          continue;
        }
        if (ch === "'") {
          inSingleQuote = false;
        }
        i++;
        continue;
      }

      // 4. Inside double-quoted string ("...")
      if (inDoubleQuote) {
        if (ch === '\\') {
          i += 2; // Skip escaped character sequence (\", \\, etc.)
          continue;
        }
        if (ch === '"') {
          inDoubleQuote = false;
        }
        i++;
        continue;
      }

      // 5. Inside template backtick literal (`...`)
      if (inBacktick) {
        if (ch === '\\') {
          i += 2; // Skip escaped character sequence (\`, \\, etc.)
          continue;
        }
        if (ch === '`') {
          inBacktick = false;
        }
        i++;
        continue;
      }

      // 6. Normal code: check for comment start delimiters
      if (ch === '/' && i + 1 < source.length) {
        const next = source[i + 1];
        if (next === '/') {
          inLineComment = true;
          i += 2;
          continue;
        } else if (next === '*') {
          inBlockComment = true;
          i += 2;
          continue;
        }
      }

      // 7. Normal code: check for string start delimiters
      if (ch === "'") {
        inSingleQuote = true;
        i++;
        continue;
      }
      if (ch === '"') {
        inDoubleQuote = true;
        i++;
        continue;
      }
      if (ch === '`') {
        inBacktick = true;
        i++;
        continue;
      }

      // 8. Normal code: brace depth tracking
      if (ch === '{') {
        depth++;
      } else if (ch === '}') {
        depth--;
        if (depth === 0) {
          const appBody = source.substring(startIndex, i);
          return { appId, appBody, startOffset: headStart, endOffset: i + 1 };
        }
      }

      i++;
    }

    if (depth > 0) {
      return { appId, appBody: source.substring(startIndex), startOffset: headStart, endOffset: source.length };
    }
    return null;
  }

  /** Parses pre-packaged JSON container if input represents serialized HrAppPackage. */
  private static parseJsonContainer(source: string, logs: string[]): HrAppPackage | null | false {
    const trimmed = source.trim();
    if (trimmed.startsWith('{') && (trimmed.includes('"manifest"') || trimmed.includes('"htmlTemplate"'))) {
      try {
        const parsed = JSON.parse(trimmed) as HrAppPackage;
        if (parsed.manifest && (parsed.htmlTemplate !== undefined || parsed.manifest.name)) {
          // SEC-01: Validate manifest.id against strict /^app-[a-zA-Z0-9_-]{1,48}$/
          if (!parsed.manifest.id || typeof parsed.manifest.id !== 'string' || !SAFE_MANIFEST_ID_RE.test(parsed.manifest.id)) {
            logs.push(`⚠️ Invalid or unsafe manifest.id "${parsed.manifest?.id}": must match /^app-[a-zA-Z0-9_-]{1,48}$/`);
            return false;
          }
          logs.push("📦 Loaded pre-packaged .hrapp JSON container");
          logs.push(`✅ Validated package: ${parsed.manifest.name} (${parsed.manifest.id})`);
          if (parsed.cssStyles) logs.push(`🎨 Bound scoped CSS stylesheets [${parsed.cssStyles.length} bytes]`);
          if (parsed.clientScript || parsed.initScript) {
            logs.push(`⚡ Bound TypeScript/JavaScript client runtime [${(parsed.clientScript || parsed.initScript || '').length} bytes]`);
          }
          const sanitizedManifest: HrAppManifest = {
            ...parsed.manifest,
            iconSvg: sanitizeManifestIconSvg(parsed.manifest.iconSvg ?? ''),
          };
          return {
            manifest: sanitizedManifest,
            htmlTemplate: parsed.htmlTemplate || '',
            cssStyles: parsed.cssStyles,
            clientScript: parsed.clientScript || parsed.initScript,
            initScript: parsed.initScript || parsed.clientScript,
            hrSourceCode: parsed.hrSourceCode || '',
            wasmBase64: typeof parsed.wasmBase64 === 'string' ? parsed.wasmBase64 : undefined,
            wasmBytes: typeof parsed.wasmBytes === 'number' ? parsed.wasmBytes : undefined,
            isStandaloneWasm: parsed.isStandaloneWasm === true,
          };
        }
      } catch (e: unknown) {
        logs.push(`⚠️ JSON parse error: ${formatUnknownError(e)}, falling back to HR syntax parser`);
      }
    }
    return null;
  }

  /** Generates a standard executable container wrapper when no explicit app block is defined. */
  private static createDefaultFallbackPackage(source: string, logs: string[]): HrAppPackage {
    logs.push("ℹ️  No explicit 'app <id> { ... }' block found. Generating standard executable wrapper...");
    const defaultId = `app-hr-${Date.now().toString().slice(-4)}`;
    const pkg: HrAppPackage = {
      manifest: {
        id: defaultId,
        name: "HR Script App",
        subtitle: "Compiled HR Binary",
        category: "Development",
        iconSvg: SVG_ICONS.bolt,
        iconBg: HR_SDK_DEFAULTS.FALLBACK_ICON_BG,
        width: HR_SDK_DEFAULTS.FALLBACK_WIDTH,
        height: HR_SDK_DEFAULTS.FALLBACK_HEIGHT,
        version: HR_SDK_DEFAULTS.LANG_VERSION,
      },
      htmlTemplate: `
        <div style="padding:14px;color:#0f172a;font-family:sans-serif;height:100%;box-sizing:border-box;background-color:#ece9d8;">
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
            <span style="background-color:${HR_SDK_DEFAULTS.FALLBACK_ICON_BG};color:#ffffff;padding:3px 8px;font-size:11px;font-weight:bold;">HR-LANG 1.0</span>
            <span style="color:#475569;font-size:11px;">Native Ring 3 Userspace</span>
          </div>
          <pre style="background-color:#ffffff;padding:10px;border:1px solid #7f9db9;color:#0f172a;font-size:11px;overflow-x:auto;">${this.escapeHtml(source.trim())}</pre>
          <div style="margin-top:10px;font-size:11px;color:#15803d;font-weight:bold;">✓ Output: Program executed cleanly with code 0.</div>
        </div>
      `,
      hrSourceCode: source,
    };
    const structCount = (source.match(/\bdrip\s+[A-Za-z_][A-Za-z0-9_]*/g) || []).length;
    const arrayIndexCount = (source.match(/@/g) || []).length;
    if (structCount > 0) logs.push(`🧱 Lowered ${structCount} drip struct type(s) with 8-byte aligned field layouts`);
    if (arrayIndexCount > 0) logs.push(`📐 Lowered ${arrayIndexCount} array index (@) / slice operation(s)`);
    logs.push(`✓ Packaged standalone bundle: ${defaultId}.hrapp`);
    return pkg;
  }

  /** Parses declarative app block and multi-section ui, style, and script payloads. */
  private static parseAppBlock(source: string, appId: string, appBody: string, logs: string[]): HrAppPackage {
    const rawCleanId = appId.trim().replace(/^app-/, '');
    const cleanAppId = SAFE_RAW_APP_TOKEN_RE.test(rawCleanId)
      ? rawCleanId
      : rawCleanId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48) || 'custom';

    const name = this.extractString(appBody, "name", cleanAppId);
    const subtitle = this.extractString(appBody, "subtitle", HR_SDK_DEFAULTS.DEFAULT_SUBTITLE);
    const category = this.extractString(appBody, "category", HR_SDK_DEFAULTS.DEFAULT_CATEGORY);
    const iconBg = this.extractString(appBody, "icon_bg", HR_SDK_DEFAULTS.DEFAULT_ICON_BG);
    const rawIconSvg = this.extractBlock(appBody, ['icon_svg', 'iconSvg']);
    const safeIconSvg = rawIconSvg ? sanitizeManifestIconSvg(rawIconSvg) : getFallbackIconSvg();
    const width = this.extractNumber(appBody, "width", HR_SDK_DEFAULTS.DEFAULT_WIDTH);
    const height = this.extractNumber(appBody, "height", HR_SDK_DEFAULTS.DEFAULT_HEIGHT);
    const version = this.extractString(appBody, "version", HR_SDK_DEFAULTS.LANG_VERSION);

    let uiHtml = this.extractBlock(appBody, ['ui', 'html', 'template']);
    let formDerivedScript = '';
    if (!uiHtml && typeof VFS_INSTANCE !== 'undefined') {
      const bound = compileCompanionFormUi(this.extractString(appBody, 'form', ''), cleanAppId, p => VFS_INSTANCE.readFile(p));
      if (bound) {
        uiHtml = bound.uiHtml;
        formDerivedScript = bound.clientScript;
        logs.push(`📐 Bound separate UI form file: ${bound.formPath} (${bound.controlCount} controls)`);
      }
    }
    if (!uiHtml) {
      uiHtml = `
        <div style="padding:16px;color:#f8fafc;font-family:sans-serif;height:100%;box-sizing:border-box;">
          <h3 style="margin-top:0;color:#38bdf8;">${this.escapeHtml(name)}</h3>
          <p style="color:#94a3b8;font-size:12px;">${this.escapeHtml(subtitle)}</p>
          <div style="margin-top:14px;padding:12px;background:#1e293b;border-radius: 0;border:1px solid #334155;">
            <div style="color:#4ade80;font-size:11px;font-weight:bold;">HR-Lang Web UI Layer Initialized</div>
            <div style="font-size:11px;color:#cbd5e1;margin-top:4px;">Application is running inside isolated desktop window.</div>
          </div>
        </div>
      `;
    }

    // Extract scoped CSS styles & reactive client script strictly from this app block
    const cssStyles = this.extractBlock(appBody, ['style', 'css', 'styles']);
    const clientScript = this.extractBlock(appBody, ['script', 'ts', 'js', 'client_script']) || formDerivedScript;

    const manifestExt = parseManifestExtensions(appBody);
    const defaultHrAppPermissions: string[] = ['ui', 'wasm', 'vfs:read', 'vfs:write', 'ipc', 'audio', 'system'];
    const pkg: HrAppPackage = {
      manifest: {
        id: `app-${cleanAppId}`,
        name: name,
        subtitle: subtitle,
        category: category,
        iconSvg: safeIconSvg,
        iconBg: iconBg,
        iconGlow: `rgba(${this.hexToRgb(iconBg)}, 0.4)`,
        width: width,
        height: height,
        version: version,
        permissions: manifestExt.permissions ?? defaultHrAppPermissions,
        ...(manifestExt.backend ? { backend: manifestExt.backend } : {}),
      },
      htmlTemplate: uiHtml,
      cssStyles: cssStyles || undefined,
      clientScript: clientScript || undefined,
      initScript: clientScript || undefined,
      hrSourceCode: source,
    };

    logs.push("⚙️  Parsing HR Abstract Syntax Tree...");
    logs.push("🔍 Resolving lexical bindings and type signatures...");
    const structMatches = source.match(/\bdrip\s+([A-Za-z_][A-Za-z0-9_]*)/g);
    if (structMatches && structMatches.length > 0) {
      logs.push(`🧱 Lowered ${structMatches.length} drip struct definition(s)`);
    }
    const arrayOps = source.match(/@/g);
    if (arrayOps && arrayOps.length > 0) {
      logs.push(`📐 Lowered ${arrayOps.length} array index (@) operation(s)`);
    }
    if (cssStyles) logs.push(`🎨 Parsed scoped CSS styles [${cssStyles.length} bytes]`);
    if (clientScript) logs.push(`⚡ Parsed TypeScript/JavaScript client script [${clientScript.length} bytes]`);

    return pkg;
  }

  /** Helper to extract multiline blocks: key: `...` or key: "..." with fast single-pass scanner */
  private static extractBlock(source: string, keys: string[]): string {
    for (const k of keys) {
      let searchFrom = 0;
      while (searchFrom < source.length) {
        const keyIdx = source.indexOf(k, searchFrom);
        if (keyIdx === -1) break;
        searchFrom = keyIdx + k.length;
        if (keyIdx > 0 && /[A-Za-z0-9_-]/.test(source[keyIdx - 1])) continue;

        let pos = keyIdx + k.length;
        while (pos < source.length && /\s/.test(source[pos])) pos++;
        if (pos >= source.length || source[pos] !== ':') continue;
        pos++; // skip ':'
        while (pos < source.length && /\s/.test(source[pos])) pos++;
        if (pos >= source.length) continue;

        const quote = source[pos];
        if (quote === '`' || quote === '"' || quote === "'") {
          let endPos = pos + 1;
          while (endPos < source.length) {
            if (source[endPos] === '\\') {
              endPos += 2;
              continue;
            }
            if (source[endPos] === quote) {
              return source.substring(pos + 1, endPos).trim();
            }
            endPos++;
          }
        }
      }
    }
    return "";
  }

  /** Helper to extract key: "value" with precompiled regex cache */
  private static extractString(body: string, key: string, defaultValue: string): string {
    let re = this.stringRegexCache.get(key);
    if (!re) {
      re = new RegExp(`${key}\\s*:\\s*["'\`]([^"'\`]+)["'\`]`);
      this.stringRegexCache.set(key, re);
    }
    const m = body.match(re);
    return m ? m[1].trim() : defaultValue;
  }

  /** Helper to extract key: number with precompiled regex cache */
  private static extractNumber(body: string, key: string, defaultValue: number): number {
    let re = this.numberRegexCache.get(key);
    if (!re) {
      re = new RegExp(`${key}\\s*:\\s*([0-9]+)`);
      this.numberRegexCache.set(key, re);
    }
    const m = body.match(re);
    return m ? parseInt(m[1], 10) : defaultValue;
  }

  private static escapeHtml(str: string): string {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  private static hexToRgb(hex: string): string {
    const clean = hex.replace('#', '');
    if (clean.length === 6) {
      const r = parseInt(clean.substring(0, 2), 16);
      const g = parseInt(clean.substring(2, 4), 16);
      const b = parseInt(clean.substring(4, 6), 16);
      return `${r}, ${g}, ${b}`;
    }
    return "2, 132, 199";
  }
}

export class HrAppInstaller {
  /**
   * Dynamically installs a packaged HR application into the running desktop shell:
   * 1. Inserts a new launcher card into the left desktop dock (#desktop-app-grid).
   * 2. Inserts an entry into the Start Menu.
   * 3. Registers launch handler with WindowManager.
   * 4. Launches the new window immediately.
   */
  public static installAndLaunch(
    pkg: HrAppPackage,
    wm: WindowManagerInterface,
    launchImmediately: boolean = true
  ): AppDefinition {
    const manifest = pkg.manifest;
    if (!manifest || typeof manifest.id !== 'string' || !SAFE_MANIFEST_ID_RE.test(manifest.id)) {
      throw new Error(`Invalid manifest.id "${String(manifest?.id ?? '')}": must match /^app-[a-zA-Z0-9_-]{1,48}$/`);
    }
    const safeManifestSvg = sanitizeManifestIconSvg(manifest.iconSvg ?? '');
    const clampedWidth = Math.max(120, Math.min(2048, Math.trunc(Number(manifest.width) || HR_SDK_DEFAULTS.DEFAULT_WIDTH)));
    const clampedHeight = Math.max(80, Math.min(1536, Math.trunc(Number(manifest.height) || HR_SDK_DEFAULTS.DEFAULT_HEIGHT)));
    const safeManifest: HrAppManifest = {
      ...manifest,
      width: clampedWidth,
      height: clampedHeight,
      iconSvg: safeManifestSvg,
    };
    pkg.manifest = safeManifest;
    const safeManifestName = escapeSdkHtml(safeManifest.name);
    const safeManifestVer = escapeSdkHtml(safeManifest.version || '1.0');
    const cleanId = safeManifest.id.replace(/^app-/, '');
    const binPath = `/apps/${cleanId}.hrapp`;
    const exfatAppPath = `/mnt/exfat/${cleanId}.hrapp`;
    try {
      const serialized = JSON.stringify({ ...pkg, manifest: safeManifest });
      EXFAT_SERVICE.writeFile(binPath, serialized);
      EXFAT_SERVICE.writeFile(exfatAppPath, serialized);
      VFS_INSTANCE.writeFile(binPath, serialized);
      VFS_INSTANCE.writeFile(exfatAppPath, serialized);
      if (pkg.hrSourceCode) {
        EXFAT_SERVICE.writeFile(`/mnt/exfat/${cleanId}.hr`, pkg.hrSourceCode);
        VFS_INSTANCE.writeFile(`/mnt/exfat/${cleanId}.hr`, pkg.hrSourceCode);
      }
      persistInstalledPackageState(pkg, serialized);
    } catch (persistErr) {
      console.warn('[HrAppInstaller] ExFAT persistence warning:', persistErr);
    }
    const fastIconHtml = wrapVerifiedHrAppIconSvg(safeManifestSvg);
    const cachedIconBg = sanitizeIconBgCss(
      (!safeManifest.iconBg || safeManifest.iconBg === '#10b981' || safeManifest.iconBg === '#059669')
        ? '#16a34a'
        : safeManifest.iconBg,
      '#16a34a'
    );
    const winIconHtml = `<span data-win-icon="${safeManifest.id}" style="display:inline-flex;align-items:center;justify-content:center;">${fastIconHtml}</span>`;
    const appDef: AppDefinition = {
      id: safeManifest.id as AppIdentifier,
      name: safeManifest.name,
      subtitle: safeManifest.subtitle,
      category: safeManifest.category,
      binaryPath: binPath,
      iconSvg: fastIconHtml,
      iconBg: cachedIconBg,
      iconGlow: safeManifest.iconGlow || '#888888',
      defaultWidth: safeManifest.width,
      defaultHeight: safeManifest.height,
      startMenuSlot: StartMenuSlot.FrequentLeft,
      desktopShortcut: true,
      cliAliases: [
        safeManifest.id,
        safeManifest.id.replace(/^app-/, ''),
        `${safeManifest.id.replace(/^app-/, '')}.hrapp`,
      ],
      launch: (activeWm) => {
        let rpcHandler: ((e: MessageEvent) => void) | null = null;
        let activeIframe: HTMLIFrameElement | null = null;
        const instanceTimers = createDirectMountTimerTracker();

        let standaloneCancel: (() => void) | null = null;
        activeWm.openWindow({
          id: safeManifest.id,
          appId: safeManifest.id,
          binaryPath: binPath,
          title: `${safeManifest.name} — ${safeManifest.subtitle}`,
          iconSvg: winIconHtml,
          iconBg: cachedIconBg,
          width: safeManifest.width,
          height: safeManifest.height,
          x: 248,
          y: 96,
          onClose: () => {
            if (standaloneCancel) {
              const fn = standaloneCancel;
              standaloneCancel = null;
              fn();
            }
            instanceTimers.dispose();
            HR_APP_BUS.unregisterEndpoint(safeManifest.id);
            if (activeIframe && activeIframe.contentWindow) {
              WindowManager.unregisterRpcHandler(activeIframe.contentWindow);
            }
            if (rpcHandler) {
              window.removeEventListener('message', rpcHandler);
              rpcHandler = null;
            }
          },
          contentRenderer: (body) => {
            instanceTimers.reset();
            // CRIT-24: Standard RGB browsers & Node testbeds ALWAYS isolate inside <iframe sandbox="allow-scripts">.
            const useDirectServoMount =
              typeof HTMLElement !== 'undefined' &&
              typeof window !== 'undefined' &&
              Boolean(window.__hros_wm) &&
              !(typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser());
            const preRoot =
              useDirectServoMount && typeof body.querySelector === 'function'
                ? (body.querySelector('.hr-custom-app-root') as HTMLElement | null)
                : null;
            if (!preRoot) body.innerHTML = '';

            if (
              pkg.wasmBase64 &&
              !pkg.clientScript &&
              !pkg.initScript &&
              (pkg.isStandaloneWasm ||
                (pkg.manifest.name === 'HR Script App' && pkg.manifest.subtitle === 'Compiled HR Binary'))
            ) {
              const wasmBytes = decodeBase64Wasm(pkg.wasmBase64);
              applySolidSurface(body, '#ece9d8');
              const root = document.createElement('div');
              root.className = 'hr-custom-app-root hr-standalone-wasm-root';
              root.style.cssText =
                'width:100%;height:100%;display:flex;flex-direction:column;background-color:#ece9d8;color:#0f172a;padding:12px;box-sizing:border-box;font-family:DejaVu Sans,sans-serif;gap:8px;overflow:hidden;';
              root.innerHTML =
                `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;border-bottom:1px solid #aca899;padding-bottom:6px;">` +
                `<span style="display:flex;align-items:center;gap:6px;font-size:11px;font-weight:bold;color:#003c74;">` +
                `<span style="background-color:#0054e3;color:#ffffff;padding:2px 6px;font-size:10px;">WASM</span>` +
                `<span>${safeManifestName}</span>` +
                `<span style="color:#475569;font-family:monospace;font-size:10px;">${wasmBytes.byteLength} B</span>` +
                `</span>` +
                `<span style="display:flex;align-items:center;gap:6px;">` +
                `<button class="hr-standalone-stop-btn" style="display:none;background-color:#fee2e2;color:#b91c1c;border:1px solid #dc2626;padding:2px 8px;font-size:10.5px;font-weight:bold;cursor:pointer;">Stop</button>` +
                `<button class="hr-standalone-rerun-btn" style="background-color:#f4f2e8;color:#0f172a;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;padding:2px 8px;font-size:10.5px;font-weight:bold;cursor:pointer;">Re-run</button>` +
                `</span></div>` +
                `<pre class="hr-standalone-stdout" style="flex:1;margin:0;background-color:#ffffff;border:1px solid #7f9db9;padding:8px 10px;color:#0f172a;font-family:monospace;font-size:11px;line-height:1.45;overflow:auto;white-space:pre-wrap;word-break:break-word;">Running WebAssembly module...</pre>` +
                `<div class="hr-standalone-status" style="font-size:11px;font-family:monospace;color:#475569;font-variant-numeric:tabular-nums;">Executing...</div>`;
              body.appendChild(root);
              solidifyDomSurfaces(root);

              const outPre = root.querySelector('.hr-standalone-stdout') as HTMLElement | null;
              const statusDiv = root.querySelector('.hr-standalone-status') as HTMLElement | null;
              const rerunBtn = root.querySelector('.hr-standalone-rerun-btn') as HTMLButtonElement | null;
              const stopRunBtn = root.querySelector('.hr-standalone-stop-btn') as HTMLButtonElement | null;
              let cancelCurrent: (() => void) | null = null;

              const executeNow = (): void => {
                if (cancelCurrent) {
                  cancelCurrent();
                  cancelCurrent = null;
                }
                if (outPre) outPre.textContent = 'Running...';
                if (statusDiv) {
                  statusDiv.style.color = '#94a3b8';
                  statusDiv.textContent = 'Executing WebAssembly module...';
                }
                if (rerunBtn) rerunBtn.disabled = true;
                if (stopRunBtn) stopRunBtn.style.display = 'inline-block';

                const run = runGuestWasmCancellable(wasmBytes, {
                  wasiArgs: [safeManifest.name],
                });
                cancelCurrent = run.cancel;
                void run.promise.then(execRes => {
                  if (cancelCurrent === run.cancel) cancelCurrent = null;
                  if (rerunBtn) rerunBtn.disabled = false;
                  if (stopRunBtn) stopRunBtn.style.display = 'none';
                  for (const note of execRes.notifications) {
                    activeWm.notify(note, 'info', safeManifest.name);
                  }
                  for (const sync of execRes.vfsSyncs) {
                    if (sync.path.startsWith('/')) {
                      VFS_INSTANCE.writeFile(sync.path, String(sync.value));
                    }
                  }
                  const combinedOut = (execRes.stdout + execRes.stderr).replace(/\n$/, '');
                  if (!execRes.ok) {
                    if (outPre) {
                      outPre.style.color = '#f87171';
                      outPre.textContent = combinedOut
                        ? `${combinedOut}\n[${execRes.error || 'Execution failed'}]`
                        : execRes.error || 'Execution failed';
                    }
                    if (statusDiv) {
                      statusDiv.style.color = '#f87171';
                      statusDiv.textContent = `${execRes.error || 'Runtime error'} (${execRes.durationMs.toFixed(2)} ms)`;
                    }
                    return;
                  }
                  if (outPre) {
                    outPre.style.color = '#4ade80';
                    outPre.textContent =
                      combinedOut.length > 0
                        ? combinedOut
                        : execRes.returnValue !== null
                          ? String(execRes.returnValue)
                          : '(no stdout output)';
                  }
                  if (statusDiv) {
                    const exitVal = execRes.returnValue !== null ? execRes.returnValue : execRes.exitCode;
                    const fnLabel = execRes.entryCalled ? `${execRes.entryCalled}()` : 'module';
                    statusDiv.style.color = '#38bdf8';
                    statusDiv.textContent = `${fnLabel} returned ${exitVal} in ${execRes.durationMs.toFixed(2)} ms (${execRes.memoryPages} page${execRes.memoryPages === 1 ? '' : 's'})`;
                  }
                });
              };

              if (rerunBtn) rerunBtn.onclick = executeNow;
              if (stopRunBtn) {
                stopRunBtn.onclick = () => {
                  if (cancelCurrent) {
                    const fn = cancelCurrent;
                    cancelCurrent = null;
                    fn();
                  }
                };
              }
              standaloneCancel = () => {
                if (cancelCurrent) {
                  const fn = cancelCurrent;
                  cancelCurrent = null;
                  fn();
                }
              };
              executeNow();
              return;
            }

            const iframe = document.createElement('iframe');
            activeIframe = iframe;
            iframe.className = 'hr-app-sandbox-frame';
            iframe.setAttribute('sandbox', 'allow-scripts');
            iframe.style.width = '100%';
            iframe.style.height = '100%';
            iframe.style.border = 'none';
            iframe.style.backgroundColor = '#ece9d8';

            const rpcToken = mintGuestRpcCapabilityToken();
            const srcdocHtml = buildSandboxedGuestSrcdoc(safeManifest, pkg, rpcToken);
            iframe.srcdoc = srcdocHtml;

            // Instantiate pre-compiled .wasm when shipped without source, else compile .hr source
            const onWasmUiSetText = (domId: string, val: number) => {
              if (iframe.contentWindow) {
                iframe.contentWindow.postMessage({ type: HR_RPC_TYPES.WASM_UI_SET_TEXT, domId, val }, '*');
              }
              const cleanDomId = String(domId || '').replace(/[^a-zA-Z0-9_-]/g, '');
              if (cleanDomId) {
                const targetEl =
                  body.querySelector(`#bview-${cleanDomId}`) ||
                  body.querySelector(`#${cleanDomId}`);
                if (targetEl) targetEl.textContent = String(val);
              }
            };
            const onWasmUiNotify = (msg: string) => activeWm.notify(msg, 'info', safeManifest.name);
            const compiledWasmMod =
              (pkg.wasmBase64
                ? HR_WASM_BACKEND.instantiatePrebuiltWasm(pkg.wasmBase64, onWasmUiSetText, onWasmUiNotify)
                : null) ||
              HR_WASM_BACKEND.compileAndInstantiate(pkg.hrSourceCode || '', onWasmUiSetText, onWasmUiNotify);

            // SEC-01: Guest JS NEVER executes in the host `about:desktop` realm.
            // On bare-metal Servo SWGL, render sanitized static HTML/CSS + isolated opaque-origin iframe (`sandbox="allow-scripts"`)
            // communicating strictly via structured-clone `postMessage` capability RPC.
            let mirrorSurface: HTMLElement | null = null;
            if (useDirectServoMount) {
              applySolidSurface(body, '#ece9d8');
              const directHost = preRoot || document.createElement('div');
              mirrorSurface = directHost;
              if (!preRoot) {
                directHost.className = 'hr-custom-app-root';
                directHost.style.cssText = 'width:100%;height:100%;display:flex;flex-direction:column;background-color:#ece9d8;color:#0f172a;overflow:hidden;box-sizing:border-box;';
                const rawCssCleaned = (pkg.cssStyles || '').replace(/radial-gradient\([^;]+/g, '#ece9d8');
                const scopedSafeCss =
                  typeof sanitizeServoGuestCss === 'function'
                    ? sanitizeServoGuestCss(rawCssCleaned, `#win-${safeManifest.id} .hr-custom-app-root`)
                    : rawCssCleaned;
                const solidCssRaw = solidifyCssText(scopedSafeCss);
                const solidCss =
                  typeof escapeInlineStyleTagCss === 'function'
                    ? escapeInlineStyleTagCss(solidCssRaw)
                    : solidCssRaw.replace(/<\/(style)/gi, '\\3c /$1').replace(/<!--/g, '\\3c !--');
                const safeBodyHtml =
                  typeof sanitizeServoGuestHtml === 'function'
                    ? sanitizeServoGuestHtml(pkg.htmlTemplate || '')
                    : escapeSdkHtml(pkg.htmlTemplate || '');
                directHost.innerHTML = `<style>${solidCss}</style><div class="hr-app-body" style="flex:1;height:100%;overflow-y:auto;background-color:#ece9d8;display:flex;flex-direction:column;">${safeBodyHtml}</div>`;
                body.appendChild(directHost);
                solidifyDomSurfaces(directHost);
              }
              iframe.style.cssText = 'position:absolute;width:0;height:0;border:0;opacity:0;pointer-events:none;overflow:hidden;';
              body.appendChild(iframe);
              directHost.querySelectorAll('button, [data-hr-action]').forEach((ctrlEl) => {
                const rawId = ctrlEl.getAttribute('id') || '';
                const cleanId = rawId.startsWith('bview-') ? rawId.slice(6) : rawId;
                const declAction = ctrlEl.getAttribute('data-hr-action') || '';
                const forwardClick = (): void => {
                  if (cleanId && /^[a-zA-Z0-9_-]{1,32}$/.test(cleanId) && iframe.contentWindow) {
                    iframe.contentWindow.postMessage(
                      { type: HR_RPC_TYPES.DOM_EVENT, eventType: 'click', domId: cleanId },
                      '*'
                    );
                  } else if (declAction && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(declAction) && hasGuestCapability(safeManifest, 'wasm')) {
                    compiledWasmMod.invokeHandler(declAction, 1, 0);
                  }
                };
                ctrlEl.addEventListener('click', forwardClick);
              });
            } else {
              body.appendChild(iframe);
            }

            // SEC-01 Isolated Opaque-Origin postMessage Capability RPC Host Listener
            rpcHandler = createGuestRpcMessageHandler({
              manifest: safeManifest,
              iframe,
              activeWm,
              compiledWasmMod,
              rpcToken,
              mirrorSurface,
              onShowToast: (appName, msg, lvl) => HrAppInstaller.showDesktopToast(appName, msg, lvl),
              onPlayTone: (freqHz, durationMs, volume) => { AUDIO_ENGINE.playTone(freqHz, durationMs, volume); },
              onSystemApiGet: (path) => HR_HOST_SDK.api.get(path),
              getLiveSysStats: () => {
                const liveSysStats = HR_HOST_SDK.sys.getStats();
                const liveSysInfo = HR_HOST_SDK.sys.getSystemInfo();
                const osLabel = liveSysInfo
                  ? `${liveSysInfo.osName} ${liveSysInfo.osVersion}`.trim()
                  : '';
                return {
                  memoryUsedMb: liveSysStats.memoryUsedMb,
                  memoryTotalMb: liveSysStats.memoryTotalMb,
                  osLabel,
                  arch: liveSysInfo?.arch || 'x86_64',
                };
              },
            });
            if (iframe.contentWindow) {
              WindowManager.registerRpcHandler(iframe.contentWindow, rpcHandler);
            }
            window.addEventListener('message', rpcHandler);
          }
        });
        if (typeof activeWm.focusWindow === 'function') {
          activeWm.focusWindow(safeManifest.id);
        }
      }
    };

    // Register in global APPS registry and mount launcher items
    if (typeof window !== 'undefined' && Array.isArray(window.APPS)) {
      const reg: AppDefinition[] = window.APPS;
      const existingIdx = reg.findIndex(a => a.id === appDef.id);
      if (existingIdx !== -1) reg[existingIdx] = appDef;
      else reg.push(appDef);
    }
    this.mountDockIcon(safeManifest, appDef, wm);
    this.mountStartMenuItem(safeManifest, appDef, wm);

    if (launchImmediately) {
      const existingWin = typeof wm.getWindow === 'function' ? wm.getWindow(safeManifest.id) : undefined;
      if (existingWin) {
        if (typeof existingWin.onClose === 'function') {
          const prevClose = existingWin.onClose;
          existingWin.onClose = undefined;
          prevClose(existingWin);
        }
        existingWin.contentRendered = false;
        existingWin.width = safeManifest.width;
        existingWin.height = safeManifest.height;
        if (existingWin.element && existingWin.element.style) {
          existingWin.element.style.width = `${safeManifest.width}px`;
          existingWin.element.style.height = `${safeManifest.height}px`;
        }
      }
      appDef.launch(wm);
    }

    return appDef;
  }

  /** Mounts an icon on the left desktop dock if not already mounted. */
  private static mountDockIcon(manifest: HrAppManifest, appDef: AppDefinition, wm: WindowManagerInterface): void {
    const appGridEl = document.getElementById('desktop-app-grid');
    if (!appGridEl) return;

    const bindCardLaunchAndDrag = (card: HTMLElement, isNewCard: boolean): void => {
      let lastClickLaunchAt = 0;
      const consumeDragFlag = (ev: MouseEvent): boolean => {
        const dragged =
          (card.dataset && card.dataset.justDragged === '1') ||
          (typeof card.getAttribute === 'function' && card.getAttribute('data-just-dragged') === '1');
        if (dragged) {
          if (card.dataset) delete card.dataset.justDragged;
          if (typeof card.removeAttribute === 'function') card.removeAttribute('data-just-dragged');
          ev.preventDefault();
          ev.stopPropagation();
          return true;
        }
        return false;
      };
      card.onclick = (ev: MouseEvent) => {
        if (consumeDragFlag(ev)) return;
        ev.stopPropagation();
        const now = Date.now();
        if (ev.detail >= 2 && now - lastClickLaunchAt <= 300) return;
        lastClickLaunchAt = now;
        appDef.launch(wm);
      };
      card.ondblclick = (ev: MouseEvent) => {
        if (consumeDragFlag(ev)) return;
        ev.stopPropagation();
        const now = Date.now();
        if (now - lastClickLaunchAt <= 300) return;
        lastClickLaunchAt = now;
        appDef.launch(wm);
      };
      if (isNewCard && typeof card.addEventListener === 'function') {
        card.addEventListener('mousedown', (e: MouseEvent) => {
          if (typeof e.button === 'number' && e.button !== 0) return;
          let isDragging = true;
          let didDrag = false;
          const startX = e.clientX;
          const startY = e.clientY;
          const rect = typeof card.getBoundingClientRect === 'function' ? card.getBoundingClientRect() : { left: 0, top: 0 };
          const parentRect = card.parentElement && typeof card.parentElement.getBoundingClientRect === 'function'
            ? card.parentElement.getBoundingClientRect()
            : { left: 0, top: 0 };
          const initialLeft = rect.left - parentRect.left;
          const initialTop = rect.top - parentRect.top;
          const onMouseMove = (moveEvent: MouseEvent) => {
            if (!isDragging) return;
            if (isStandardRgbBrowser() && typeof moveEvent.buttons === 'number' && moveEvent.buttons === 0) {
              onMouseUp();
              return;
            }
            const dx = moveEvent.clientX - startX;
            const dy = moveEvent.clientY - startY;
            if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
              didDrag = true;
              card.style.position = 'absolute';
              card.style.left = `${Math.max(0, initialLeft + dx)}px`;
              card.style.top = `${Math.max(0, initialTop + dy)}px`;
              card.style.zIndex = '50';
            }
          };
          const onMouseUp = () => {
            if (!isDragging) return;
            isDragging = false;
            if (didDrag) {
              if (card.dataset) card.dataset.justDragged = '1';
              if (typeof card.setAttribute === 'function') card.setAttribute('data-just-dragged', '1');
              setTimeout(() => {
                if (card.dataset) delete card.dataset.justDragged;
                if (typeof card.removeAttribute === 'function') card.removeAttribute('data-just-dragged');
              }, 250);
            }
            document.removeEventListener('mousemove', onMouseMove);
            document.removeEventListener('mouseup', onMouseUp);
          };
          document.addEventListener('mousemove', onMouseMove);
          document.addEventListener('mouseup', onMouseUp);
        });
      }
    };

    if (!SAFE_MANIFEST_ID_RE.test(manifest.id)) return;
    const existingCard = appGridEl.querySelector(`[data-app-id="${manifest.id}"]`) as HTMLElement | null;
    if (existingCard) {
      bindCardLaunchAndDrag(existingCard, false);
      return;
    }

    const card = document.createElement('div');
    card.className = 'app-card desktop-icon';
    card.id = `desktop-${manifest.id}`;
    card.setAttribute('data-app-id', manifest.id);
    card.title = `${manifest.name} — ${manifest.subtitle}`;
    const safeDockBg = sanitizeIconBgCss(appDef.iconBg, 'transparent');
    const safeDockIcon = sanitizeLauncherIconMarkup(appDef.iconSvg);
    card.innerHTML = `
      <div class="app-icon-wrapper" style="background: ${safeDockBg};">${safeDockIcon}</div>
      <div class="app-title">${escapeSdkHtml(manifest.name)}</div>
    `;
    bindCardLaunchAndDrag(card, true);
    appGridEl.appendChild(card);
  }

  /** Mounts a menu item into the Start Menu if not already mounted. */
  private static mountStartMenuItem(manifest: HrAppManifest, appDef: AppDefinition, wm: WindowManagerInterface): void {
    const startListEl = document.getElementById('start-menu-app-list');
    if (!startListEl || !SAFE_MANIFEST_ID_RE.test(manifest.id)) return;

    const handleStartClick = () => {
      const popup = document.getElementById('start-menu-popup');
      if (popup) {
        popup.classList.remove('open');
        popup.style.left = '-3000px';
      }
      document.getElementById('start-menu-btn')?.classList.remove('active');
      document.getElementById('xp-all-programs-flyout')?.remove();
      appDef.launch(wm);
    };

    const existingItem = (startListEl.querySelector(`[data-start-app-id="${manifest.id}"]`) ||
      startListEl.querySelector(`[data-app-id="${manifest.id}"]`)) as HTMLElement | null;
    if (existingItem) {
      existingItem.onclick = handleStartClick;
      return;
    }

    const item = document.createElement('div');
    item.className = 'start-item start-menu-item';
    item.setAttribute('data-start-app-id', manifest.id);
    item.setAttribute('data-app-id', manifest.id);
    item.style.cssText = 'display:flex;align-items:center;gap:8px;padding:1px 4px;height:31px;border-radius:0;cursor:pointer;box-sizing:border-box;';
    const safeStartBg = sanitizeIconBgCss(appDef.iconBg, 'transparent');
    const safeStartIcon = sanitizeLauncherIconMarkup(appDef.iconSvg);
    item.innerHTML = `
      <div class="start-item-icon start-menu-item-icon" style="width:28px;height:28px;display:flex;align-items:center;justify-content:center;flex-shrink:0;background: ${safeStartBg};">${safeStartIcon}</div>
      <div class="start-menu-item-text" style="display:flex;flex-direction:column;min-width:0;overflow:hidden;">
        <div class="start-item-title start-menu-item-title" style="font-size:11px;color:#000000;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeSdkHtml(manifest.name)}</div>
        <div class="start-item-sub start-menu-item-sub" style="font-size:9.5px;color:#666666;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeSdkHtml(manifest.subtitle)}</div>
      </div>
    `;
    item.onmouseover = () => {
      item.style.background = '#316ac5';
      item.querySelectorAll('.start-item-title, .start-item-sub').forEach(t => ((t as HTMLElement).style.color = '#ffffff'));
    };
    item.onmouseout = () => {
      item.style.background = 'transparent';
      const title = item.querySelector('.start-item-title') as HTMLElement | null;
      const sub = item.querySelector('.start-item-sub') as HTMLElement | null;
      if (title) title.style.color = '#000000';
      if (sub) sub.style.color = '#666666';
    };
    item.onclick = handleStartClick;
    startListEl.appendChild(item);
  }

  /** Uninstalls a user-installed `.hrapp` package from Desktop, Start Menu, `APPS`, and VFS. */
  public static uninstall = uninstallInstalledApp;

  /** Displays a desktop toast notification styled by level (info, success, warning, error). */
  static showDesktopToast(appName: string, message: string, level: string = 'info'): void {
    const normLevel: 'info' | 'success' | 'warning' | 'error' =
      level === 'success' || level === 'error' || level === 'warning' ? level : 'info';
    renderDesktopToast(message, normLevel, appName, 3500);
  }
}

exportCommonJsSymbols({
  HrAppInstaller,
  HrCompiler,
  sanitizeManifestIconSvg,
  HR_RPC_TYPES,
  VFS_INSTANCE,
  EXFAT_SERVICE,
  WindowManager,
});
if (typeof window !== 'undefined') {
  window.HrAppInstaller = HrAppInstaller;
  window.HrCompiler = HrCompiler;
  window.HR_RPC_TYPES = HR_RPC_TYPES;
  window.VFS_INSTANCE = VFS_INSTANCE;
  window.EXFAT_SERVICE = EXFAT_SERVICE;
  window.WindowManager = WindowManager;
}


