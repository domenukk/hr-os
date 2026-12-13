/**
 * HR-Lang Smart Auto-Insert Editing Engine (`Enter`, `Space`, `Backspace`)
 * ========================================================================
 * Context-aware editor assistance for HR-Lang statements, block delimiters,
 * and arithmetic/comparison/logical smiley operators:
 *  - `Enter` on an HR-Lang statement appends ` >_<`
 *  - `Enter` on a line ending with bare `{` converts it to `{uwu}` + indents
 *  - `Enter` on a line ending with bare `}` converts it to `{owo}` + outdents
 *  - `Space` after an ASCII operator (`-`, `+`, `*`, `/`, `%`, `^`, `=`, `==`,
 *    `!=`, `<`, `>`, `<=`, `>=`, `&&`, `||`, `<<`, `>>`, `!`) converts it to
 *    its canonical HR-Lang token (`-_-`, `+_+`, `*_ *`, etc.)
 *  - Immediate `Backspace` reverts/removes the auto-inserted token atomically
 *    (and pressing `Backspace` immediately after ` >_<` removes all 4 chars)
 *
 * Strictly skips `app <id> { ... }` manifest headers, `ui:`/`style:`/`script:`
 * backtick blocks, `~//~` comments, `{{...}}` / quoted strings, and non-`.hr`
 * files (such as `.ts`, `.js`, `.json`, `.css`, `.html`, `.md`, `.rs`).
 */

import { exportCommonJsSymbols } from '../core/types';
import { HR_EQ_OPERATOR, HR_NEQ_OPERATOR } from '../core/hr_syntax';

export enum HrEditRegionKind {
  HrCode = 'hr_code',
  Manifest = 'manifest',
  NonHr = 'non_hr',
}

export enum HrSmartEditKind {
  StatementEnd = 'statement_end',
  BlockOpen = 'block_open',
  BlockClose = 'block_close',
  OperatorExpand = 'operator_expand',
  AtomicSuffixDelete = 'atomic_suffix_delete',
}

export const HR_STMT_TERMINATOR = '>_<';
export const HR_STMT_TERMINATOR_WITH_SPACE = ' >_<';
export const HR_BLOCK_OPEN = '{uwu}';
export const HR_BLOCK_CLOSE = '{owo}';
export const HR_COMMENT_PREFIX = '~//~';
const INDENT_STEP = '  ';

const NON_HR_FILE_EXTENSIONS: readonly string[] = [
  '.ts',
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.css',
  '.html',
  '.htm',
  '.md',
  '.rs',
  '.py',
  '.sh',
  '.toml',
  '.yaml',
  '.yml',
  '.svg',
  '.xml',
  '.s',
  '.ll',
];

const ALREADY_TERMINATED_SUFFIXES: readonly string[] = [
  HR_STMT_TERMINATOR,
  HR_BLOCK_OPEN,
  HR_BLOCK_CLOSE,
  '{|',
  '|}',
  '\\~/',
  '/~\\',
  '{',
  '}',
  ',',
  ';',
  ':',
  '`',
];

export interface HrOperatorExpansionRule {
  readonly ascii: string;
  readonly hrToken: string;
  readonly requiresExprContext?: boolean;
  readonly skipAfterCookHeader?: boolean;
}

/**
 * Longest-first mapping derived directly from `src/lexer/token.rs`.
 * Equality tokens reuse `HR_EQ_OPERATOR` / `HR_NEQ_OPERATOR` so no
 * raw EOS literal ever appears in source.
 */
export const HR_SMART_OPERATOR_RULES: readonly HrOperatorExpansionRule[] = [
  { ascii: '==', hrToken: HR_EQ_OPERATOR },
  { ascii: '!=', hrToken: HR_NEQ_OPERATOR },
  { ascii: '<=', hrToken: '<=3' },
  { ascii: '>=', hrToken: '<=/3' },
  { ascii: '&&', hrToken: '&&>' },
  { ascii: '||', hrToken: '||>', skipAfterCookHeader: true },
  { ascii: '<<', hrToken: '<<>' },
  { ascii: '>>', hrToken: '<>>' },
  { ascii: '+', hrToken: '+_+' },
  { ascii: '-', hrToken: '-_-' },
  { ascii: '*', hrToken: '*_*' },
  { ascii: '/', hrToken: '/_/', requiresExprContext: true },
  { ascii: '%', hrToken: '%_%' },
  { ascii: '^', hrToken: '^_^' },
  { ascii: '=', hrToken: '~>' },
  { ascii: '<', hrToken: '<3' },
  { ascii: '>', hrToken: '</3' },
  { ascii: '!', hrToken: '!>' },
];

export interface HrSmartEditResult {
  readonly handled: boolean;
  readonly updatedText: string;
  readonly nextLine: number;
  readonly nextCol: number;
  readonly kind?: HrSmartEditKind;
}

interface PendingAutoRevert {
  readonly kind: HrSmartEditKind;
  readonly expectedText: string;
  readonly expectedLine: number;
  readonly expectedCol: number;
  readonly revertedText: string;
  readonly revertedLine: number;
  readonly revertedCol: number;
  readonly suppressSpaceAt?: { readonly line: number; readonly col: number };
}

export function isHrLanguageFile(filePath?: string): boolean {
  if (!filePath) return true;
  const lower = filePath.trim().toLowerCase();
  if (!lower) return true;
  for (const ext of NON_HR_FILE_EXTENSIONS) {
    if (lower.endsWith(ext)) return false;
  }
  return true;
}

function isPlainTypeScriptScratchpad(source: string): boolean {
  const head = (source || '').slice(0, 200);
  if (head.includes('TypeScript Scratchpad')) return true;
  if (/^\s*(?:export\s+)?(?:function|interface|class|const|let|import)\b/.test(source)) {
    return !/\b(?:app|cook|jk|cooked|drip)\b/.test(source);
  }
  return false;
}

let cachedRegionSource: string | null = null;
let cachedRegionLines: readonly string[] = [];

function getSplitRegionLines(source: string): readonly string[] {
  const safe = source || '';
  if (cachedRegionSource === safe) return cachedRegionLines;
  cachedRegionSource = safe;
  cachedRegionLines = safe.split('\n');
  return cachedRegionLines;
}

/**
 * Classifies whether `(line, col)` (1-based) sits inside active HR-Lang code,
 * inside an `app <id> { ... }` manifest block, or inside non-HR text (template
 * literal, string, or comment).
 */
export function classifyHrEditRegion(
  source: string,
  line: number,
  col: number,
  filePath?: string
): HrEditRegionKind {
  if (!isHrLanguageFile(filePath) || isPlainTypeScriptScratchpad(source)) {
    return HrEditRegionKind.NonHr;
  }
  const lines = getSplitRegionLines(source);
  const targetLineIdx = Math.max(0, Math.min(lines.length - 1, line - 1));
  let inBacktick = false;
  let inDouble = false;
  let inSingle = false;
  let braceStrDepth = 0;
  let manifestDepth = 0;
  let justClosedManifestAtTarget = false;
  let inLineCommentAtTarget = false;

  for (let li = 0; li <= targetLineIdx; li++) {
    const rawLine = lines[li] || '';
    const limit = li === targetLineIdx ? Math.max(0, Math.min(rawLine.length, col - 1)) : rawLine.length;
    const startsAppHeader =
      manifestDepth === 0 &&
      !inBacktick &&
      !inDouble &&
      !inSingle &&
      braceStrDepth === 0 &&
      /^\s*app\s+[A-Za-z_][A-Za-z0-9_-]*\s*\{/.test(rawLine);
    let enteredAppHeaderThisLine = false;

    for (let ci = 0; ci < limit; ci++) {
      const ch = rawLine[ci];
      const next = ci + 1 < limit ? rawLine[ci + 1] : '';

      if (inBacktick) {
        if (ch === '\\') {
          ci++;
        } else if (ch === '`') {
          inBacktick = false;
        }
        continue;
      }
      if (inDouble) {
        if (ch === '\\') {
          ci++;
        } else if (ch === '"') {
          inDouble = false;
        }
        continue;
      }
      if (inSingle) {
        if (ch === '\\') {
          ci++;
        } else if (ch === "'") {
          inSingle = false;
        }
        continue;
      }
      if (braceStrDepth > 0) {
        if (ch === '{' && next === '{') {
          braceStrDepth++;
          ci++;
        } else if (ch === '}' && next === '}') {
          braceStrDepth--;
          ci++;
        }
        continue;
      }

      if (rawLine.slice(ci, ci + 4) === HR_COMMENT_PREFIX || (ch === '/' && next === '/' && manifestDepth > 0)) {
        if (li === targetLineIdx) inLineCommentAtTarget = true;
        break;
      }
      if (ch === '`') {
        inBacktick = true;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === "'") {
        // Skip possessive `'s` or bare `'` in HR code when preceded by identifier char.
        const prev = ci > 0 ? rawLine[ci - 1] : '';
        if (!/[A-Za-z0-9_)]/.test(prev)) {
          inSingle = true;
        }
        continue;
      }
      if (ch === '{' && next === '{') {
        braceStrDepth = 1;
        ci++;
        continue;
      }
      if (rawLine.slice(ci, ci + 5) === HR_BLOCK_OPEN || rawLine.slice(ci, ci + 5) === HR_BLOCK_CLOSE) {
        ci += 4;
        continue;
      }
      if ((ch === '{' && next === '|') || (ch === '|' && next === '}')) {
        ci++;
        continue;
      }
      if (ch === '{') {
        if (startsAppHeader && !enteredAppHeaderThisLine) {
          manifestDepth = 1;
          enteredAppHeaderThisLine = true;
        } else if (manifestDepth > 0) {
          manifestDepth++;
        }
      } else if (ch === '}' && manifestDepth > 0) {
        manifestDepth--;
        if (manifestDepth === 0 && li === targetLineIdx && ci === limit - 1) {
          justClosedManifestAtTarget = true;
        }
      }
    }
  }

  if (inBacktick || inDouble || inSingle || braceStrDepth > 0 || inLineCommentAtTarget) {
    return HrEditRegionKind.NonHr;
  }
  if (manifestDepth > 0 || justClosedManifestAtTarget) {
    return HrEditRegionKind.Manifest;
  }
  return HrEditRegionKind.HrCode;
}

function isArithmeticExpressionPrefix(prefixBeforeOp: string): boolean {
  const trimmed = prefixBeforeOp.trimEnd();
  if (!trimmed) return false;
  if (trimmed.includes('~>') || /^\s*(?:cooked|sus|nah|bruh|while|for)\b/.test(trimmed)) {
    return true;
  }
  if (trimmed.includes('+_+') || trimmed.includes('-_-') || trimmed.includes('*_*') || trimmed.includes('/_/')) {
    return true;
  }
  return trimmed.includes('(');
}

function shouldSkipAutoStmtTerminator(trimmedBefore: string): boolean {
  if (!trimmedBefore) return true;
  if (trimmedBefore.startsWith(HR_COMMENT_PREFIX) || trimmedBefore.startsWith('//')) return true;
  for (const suffix of ALREADY_TERMINATED_SUFFIXES) {
    if (trimmedBefore.endsWith(suffix)) return true;
  }
  if (/^(?:cook|drip|vibe|app)\b/.test(trimmedBefore)) return true;
  return false;
}

/**
 * Pure helper to expand a trailing ASCII operator right before `Space` inside
 * an expression line (reused by both the HR-Code editor and Immediate REPL).
 */
export function expandTrailingAsciiOperatorOnSpace(
  beforeCursor: string,
  allowUnconditionalDiv: boolean = false
): { readonly replaced: string; readonly rule: HrOperatorExpansionRule } | null {
  for (const rule of HR_SMART_OPERATOR_RULES) {
    if (!beforeCursor.endsWith(rule.ascii)) continue;
    const prefix = beforeCursor.slice(0, beforeCursor.length - rule.ascii.length);
    if (prefix.length > 0 && !/\s$/.test(prefix)) continue;
    if (rule.skipAfterCookHeader && /^\s*cook\s+[A-Za-z_][A-Za-z0-9_]*\s*$/.test(prefix)) {
      continue;
    }
    if (rule.requiresExprContext && !allowUnconditionalDiv && !isArithmeticExpressionPrefix(prefix)) {
      continue;
    }
    return { replaced: `${prefix}${rule.hrToken} `, rule };
  }
  return null;
}

export class HrSmartEditSession {
  private pendingRevert: PendingAutoRevert | null = null;
  private suppressedSpacePos: { readonly line: number; readonly col: number } | null = null;

  public clear(): void {
    this.pendingRevert = null;
    this.suppressedSpacePos = null;
  }

  public trySmartEnter(
    source: string,
    line: number,
    col: number,
    filePath?: string
  ): HrSmartEditResult | null {
    this.pendingRevert = null;
    this.suppressedSpacePos = null;
    if (classifyHrEditRegion(source, line, col, filePath) !== HrEditRegionKind.HrCode) {
      return null;
    }
    const lines = (source || '').split('\n');
    const lineIdx = Math.max(0, Math.min(lines.length - 1, line - 1));
    const cur = lines[lineIdx] || '';
    const idx = Math.max(0, Math.min(cur.length, col - 1));
    const before = cur.slice(0, idx);
    const after = cur.slice(idx);
    if (after.trim().length > 0) return null;

    const indentMatch = /^(\s*)/.exec(before);
    const baseIndent = indentMatch ? indentMatch[1] : '';
    const trimmedRight = before.trimEnd();
    const trimmedBoth = trimmedRight.trim();

    if (
      trimmedRight.endsWith('{') &&
      !trimmedRight.endsWith('{{') &&
      !trimmedRight.endsWith('{|')
    ) {
      const updatedLine = trimmedRight.slice(0, -1) + HR_BLOCK_OPEN;
      const nextIndent = baseIndent + INDENT_STEP;
      lines.splice(lineIdx, 1, updatedLine, nextIndent);
      const updatedText = lines.join('\n');
      const nextLine = line + 1;
      const nextCol = nextIndent.length + 1;
      this.pendingRevert = {
        kind: HrSmartEditKind.BlockOpen,
        expectedText: updatedText,
        expectedLine: nextLine,
        expectedCol: nextCol,
        revertedText: source,
        revertedLine: line,
        revertedCol: col,
      };
      return {
        handled: true,
        updatedText,
        nextLine,
        nextCol,
        kind: HrSmartEditKind.BlockOpen,
      };
    }

    if (
      trimmedRight.endsWith('}') &&
      !trimmedRight.endsWith('}}') &&
      !trimmedRight.endsWith('|}') &&
      !trimmedRight.endsWith(HR_BLOCK_OPEN) &&
      !trimmedRight.endsWith(HR_BLOCK_CLOSE)
    ) {
      const isSoleCloseBrace = trimmedBoth === '}';
      const outdented =
        isSoleCloseBrace && baseIndent.length >= INDENT_STEP.length
          ? baseIndent.slice(0, baseIndent.length - INDENT_STEP.length)
          : baseIndent;
      const updatedLine = isSoleCloseBrace
        ? outdented + HR_BLOCK_CLOSE
        : trimmedRight.slice(0, -1) + HR_BLOCK_CLOSE;
      lines.splice(lineIdx, 1, updatedLine, outdented);
      const updatedText = lines.join('\n');
      const nextLine = line + 1;
      const nextCol = outdented.length + 1;
      this.pendingRevert = {
        kind: HrSmartEditKind.BlockClose,
        expectedText: updatedText,
        expectedLine: nextLine,
        expectedCol: nextCol,
        revertedText: source,
        revertedLine: line,
        revertedCol: col,
      };
      return {
        handled: true,
        updatedText,
        nextLine,
        nextCol,
        kind: HrSmartEditKind.BlockClose,
      };
    }

    if (shouldSkipAutoStmtTerminator(trimmedBoth)) return null;

    const updatedLine = `${trimmedRight}${HR_STMT_TERMINATOR_WITH_SPACE}`;
    lines.splice(lineIdx, 1, updatedLine, baseIndent);
    const updatedText = lines.join('\n');
    const nextLine = line + 1;
    const nextCol = baseIndent.length + 1;
    this.pendingRevert = {
      kind: HrSmartEditKind.StatementEnd,
      expectedText: updatedText,
      expectedLine: nextLine,
      expectedCol: nextCol,
      revertedText: source,
      revertedLine: line,
      revertedCol: col,
    };
    return {
      handled: true,
      updatedText,
      nextLine,
      nextCol,
      kind: HrSmartEditKind.StatementEnd,
    };
  }

  public trySmartSpace(
    source: string,
    line: number,
    col: number,
    filePath?: string
  ): HrSmartEditResult | null {
    this.pendingRevert = null;
    if (
      this.suppressedSpacePos &&
      this.suppressedSpacePos.line === line &&
      this.suppressedSpacePos.col === col
    ) {
      this.suppressedSpacePos = null;
      return null;
    }
    this.suppressedSpacePos = null;
    if (classifyHrEditRegion(source, line, col, filePath) !== HrEditRegionKind.HrCode) {
      return null;
    }
    const lines = (source || '').split('\n');
    const lineIdx = Math.max(0, Math.min(lines.length - 1, line - 1));
    const cur = lines[lineIdx] || '';
    const idx = Math.max(0, Math.min(cur.length, col - 1));
    const before = cur.slice(0, idx);
    const after = cur.slice(idx);
    const match = expandTrailingAsciiOperatorOnSpace(before, false);
    if (!match) return null;

    lines[lineIdx] = match.replaced + after;
    const updatedText = lines.join('\n');
    const nextCol = match.replaced.length + 1;
    this.pendingRevert = {
      kind: HrSmartEditKind.OperatorExpand,
      expectedText: updatedText,
      expectedLine: line,
      expectedCol: nextCol,
      revertedText: source,
      revertedLine: line,
      revertedCol: col,
      suppressSpaceAt: { line, col },
    };
    return {
      handled: true,
      updatedText,
      nextLine: line,
      nextCol,
      kind: HrSmartEditKind.OperatorExpand,
    };
  }

  public trySmartBackspace(
    source: string,
    line: number,
    col: number,
    filePath?: string
  ): HrSmartEditResult | null {
    this.suppressedSpacePos = null;
    if (
      this.pendingRevert &&
      this.pendingRevert.expectedText === source &&
      this.pendingRevert.expectedLine === line &&
      this.pendingRevert.expectedCol === col
    ) {
      const rev = this.pendingRevert;
      this.pendingRevert = null;
      this.suppressedSpacePos = rev.suppressSpaceAt || null;
      return {
        handled: true,
        updatedText: rev.revertedText,
        nextLine: rev.revertedLine,
        nextCol: rev.revertedCol,
        kind: rev.kind,
      };
    }
    this.pendingRevert = null;

    if (classifyHrEditRegion(source, line, col, filePath) !== HrEditRegionKind.HrCode) {
      return null;
    }
    const lines = (source || '').split('\n');
    const lineIdx = Math.max(0, Math.min(lines.length - 1, line - 1));
    const cur = lines[lineIdx] || '';
    const idx = Math.max(0, Math.min(cur.length, col - 1));
    const before = cur.slice(0, idx);
    const after = cur.slice(idx);

    const atomicSuffix = before.endsWith(HR_STMT_TERMINATOR_WITH_SPACE)
      ? HR_STMT_TERMINATOR_WITH_SPACE
      : before.endsWith(HR_STMT_TERMINATOR)
      ? HR_STMT_TERMINATOR
      : null;
    if (!atomicSuffix) return null;

    const trimmedBefore = before.slice(0, before.length - atomicSuffix.length);
    lines[lineIdx] = trimmedBefore + after;
    return {
      handled: true,
      updatedText: lines.join('\n'),
      nextLine: line,
      nextCol: trimmedBefore.length + 1,
      kind: HrSmartEditKind.AtomicSuffixDelete,
    };
  }
}

exportCommonJsSymbols({
  HrEditRegionKind,
  HrSmartEditKind,
  HR_STMT_TERMINATOR,
  HR_BLOCK_OPEN,
  HR_BLOCK_CLOSE,
  HR_SMART_OPERATOR_RULES,
  isHrLanguageFile,
  classifyHrEditRegion,
  expandTrailingAsciiOperatorOnSpace,
  HrSmartEditSession,
});
