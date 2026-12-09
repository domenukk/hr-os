/**
 * HR-OS Standard & Scientific Calculator Application
 * ==================================================
 * Cobalt Classic Calculator with operand-decoupled state machine,
 * Standard (260x258) and Scientific (460x285) views, Hex/Dec/Oct/Bin and Deg/Rad/Grad modes,
 * parenthesized expression evaluation, and persistent session state across mode switches.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  CALC_KEYDOWN_HANDLERS,
  CalcViewMode,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WindowManagerInterface,
} from '../core/types';
import { applySolidSurface, solidifyDomSurfaces } from '../core/surface';
import { clampWindowToViewport } from '../core/window_gestures';
import { ClipboardManager } from '../core/clipboard';
import { SVG_ICONS } from '../ui/icons';

export { CalcViewMode };
export type CalcBaseMode = 'hex' | 'dec' | 'oct' | 'bin';
export type CalcAngleMode = 'deg' | 'rad' | 'grad';

const MAX_FACTORIAL_INPUT = 170;

export function computeFactorial(val: number): number {
  if (!Number.isFinite(val) || !Number.isInteger(val) || val < 0 || val > MAX_FACTORIAL_INPUT) {
    throw new Error('Invalid factorial input');
  }
  let acc = 1;
  for (let i = 2; i <= val; i++) {
    acc *= i;
  }
  return acc;
}

function formatDecimalNumber(num: number): string {
  if (!Number.isFinite(num)) return 'Error';
  if (num === 0 || Object.is(num, -0)) return '0';
  const abs = Math.abs(num);
  if (abs >= 1e-6 && abs < 1e15) {
    const rounded = Math.round(num * 1e10) / 1e10;
    return rounded === 0 || Object.is(rounded, -0) ? '0' : String(rounded);
  }
  return String(Number(num.toPrecision(12)));
}

export interface CalcSessionState {
  currentMode: CalcViewMode;
  currentBase: CalcBaseMode;
  currentAngle: CalcAngleMode;
  displayValue: string;
  numericOverride: number | null;
  previousValue: number | null;
  pendingOp: string | null;
  waitingForOperand: boolean;
  replaceOnDigit: boolean;
  historyText: string;
  memory: number;
  lastAnswer: number;
  exprBuffer: string;
  parenDepth: number;
  justClosedParen: boolean;
}

const CALC_SESSION_STATES = new WeakMap<HTMLElement, CalcSessionState>();
const SCI_NUMBER_RE = /^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/;

/**
 * Pure TypeScript mathematical expression parser & evaluator.
 * Supports +, -, *, /, ^, %, !, parentheses, scientific notation, pi, e, sqrt, trig, log/ln,
 * and standard unary-minus vs exponentiation precedence (-2^2 === -4, (-2)^2 === 4).
 */
export function evaluateMathExpression(rawExpr: string, angleMode: CalcAngleMode = 'rad'): string {
  if (!rawExpr || !rawExpr.trim()) return '0.';
  const sanitized = rawExpr
    .replace(/÷/g, '/')
    .replace(/×/g, '*')
    .replace(/\s+/g, '');

  const toRadians = (v: number): number =>
    angleMode === 'deg' ? (v * Math.PI) / 180 : angleMode === 'grad' ? (v * Math.PI) / 200 : v;

  let pos = 0;

  function peek(): string {
    return pos < sanitized.length ? sanitized[pos] : '';
  }

  function get(): string {
    return pos < sanitized.length ? sanitized[pos++] : '';
  }

  function parseExpression(): number {
    let result = parseTerm();
    while (true) {
      const op = peek();
      if (op === '+') {
        get();
        result += parseTerm();
      } else if (op === '-') {
        get();
        result -= parseTerm();
      } else {
        break;
      }
    }
    return result;
  }

  function parseTerm(): number {
    let result = parseUnary();
    while (true) {
      const op = peek();
      if (op === '*') {
        get();
        result *= parseUnary();
      } else if (op === '/') {
        get();
        const denom = parseUnary();
        if (denom === 0) throw new Error('Division by zero');
        result /= denom;
      } else if (op === '%') {
        get();
        const denom = parseUnary();
        if (denom === 0) throw new Error('Division by zero');
        result %= denom;
      } else {
        break;
      }
    }
    return result;
  }

  function parseUnary(): number {
    if (peek() === '+') {
      get();
      return parseUnary();
    }
    if (peek() === '-') {
      get();
      return -parseUnary();
    }
    return parsePower();
  }

  function parsePower(): number {
    let base = parsePostfix();
    if (peek() === '^') {
      get();
      const exponent = parseUnary();
      base = Math.pow(base, exponent);
    }
    return base;
  }

  function parsePostfix(): number {
    let val = parseAtom();
    while (peek() === '!') {
      get();
      val = computeFactorial(val);
    }
    return val;
  }

  function isIdentChar(c: string): boolean {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_';
  }

  function parseAtom(): number {
    if (peek() === '(') {
      get();
      const val = parseExpression();
      if (peek() !== ')') throw new Error('Unmatched parenthesis');
      get();
      return val;
    }
    if (peek() === 'π') {
      get();
      return Math.PI;
    }
    const funcs = ['sqrt', 'sin', 'cos', 'tan', 'log', 'ln'] as const;
    for (const fn of funcs) {
      const nextCh = sanitized[pos + fn.length] || '';
      if (sanitized.slice(pos, pos + fn.length).toLowerCase() === fn && !isIdentChar(nextCh)) {
        pos += fn.length;
        const val = parseUnary();
        if (fn === 'sqrt') {
          if (val < 0) throw new Error('Invalid input');
          return Math.sqrt(val);
        }
        if (fn === 'sin') return Math.sin(toRadians(val));
        if (fn === 'cos') return Math.cos(toRadians(val));
        if (fn === 'tan') return Math.tan(toRadians(val));
        if (fn === 'log') {
          if (val <= 0) throw new Error('Invalid input');
          return Math.log10(val);
        }
        if (val <= 0) throw new Error('Invalid input');
        return Math.log(val);
      }
    }
    if (sanitized.slice(pos, pos + 2).toLowerCase() === 'pi' && !isIdentChar(sanitized[pos + 2] || '')) {
      pos += 2;
      return Math.PI;
    }
    if ((peek() === 'e' || peek() === 'E') && !isIdentChar(sanitized[pos + 1] || '')) {
      get();
      return Math.E;
    }
    const numMatch = SCI_NUMBER_RE.exec(sanitized.slice(pos));
    if (!numMatch || !numMatch[0]) {
      throw new Error('Syntax error');
    }
    pos += numMatch[0].length;
    if (peek() === 'e' || peek() === 'E' || peek() === '.') {
      throw new Error('Malformed numeric literal');
    }
    return Number(numMatch[0]);
  }

  try {
    const val = parseExpression();
    if (pos !== sanitized.length) throw new Error('Unexpected trailing token');
    const str = formatDecimalNumber(val);
    if (str === 'Error') return 'Error';
    return str.includes('.') || str.includes('e') || str.includes('E') ? str : `${str}.`;
  } catch (err) {
    console.debug('[Calculator] Expression parse error:', err);
    return 'Error';
  }
}

const BTN_BEVEL = 'padding:0;background-color:#ece9d8;border:1px solid #7f9db9;box-shadow:inset 1px 1px 0 #fff, inset -1px -1px 0 #a0a0a0;cursor:pointer;box-sizing:border-box;font-family:DejaVu Sans,sans-serif;height:26px;';

function renderSciKeypadHtml(): string {
  const cell = (cls: string, val: string, label: string, color: string, extra: string = '', colspan: number = 1) =>
    `<td${colspan > 1 ? ` colspan="${colspan}"` : ''} style="padding:0;"><button class="calc-btn ${cls}" data-val="${val}" style="${BTN_BEVEL}width:100%;color:${color};${extra}">${label}</button></td>`;
  const sci = (val: string, label: string) => cell('sci', val, label, '#000080', 'font-size:10px;');
  const hex = (val: string, label: string = val, span: number = 1) =>
    cell('hex-key', val, label, '#0000ff', 'font-size:10.5px;font-weight:bold;', span);
  const rows = [
    `${sci('(', '(')}${sci(')', ')')}${sci('ln', 'ln')}${sci('log', 'log')}${hex('A')}`,
    `${sci('sin', 'sin')}${sci('cos', 'cos')}${sci('tan', 'tan')}${sci('n!', 'n!')}${hex('B')}`,
    `${sci('x^2', 'x²')}${sci('x^3', 'x³')}${sci('x^y', 'xʸ')}${sci('Mod', 'Mod')}${hex('C_hex', 'C')}`,
    `${sci('pi', 'π')}${sci('10^x', '10ˣ')}${sci('e', 'e')}${hex('D')}${hex('E')}`,
    `${hex('F', 'F', 4)}${sci('Ans', 'Ans')}`,
  ];
  return `<table style="display:table;table-layout:fixed;border-collapse:separate;border-spacing:3px;width:205px;"><colgroup>${'<col style="width:38px;" />'.repeat(5)}</colgroup>${rows.map(r => `<tr>${r}</tr>`).join('')}</table>`;
}

function renderStdKeypadHtml(): string {
  const btn = (tdW: number, cls: string, val: string, label: string, btnW: number, color: string, fs: string = '10.5px', span: number = 1) =>
    `<td${span > 1 ? ` colspan="${span}"` : ''} style="width:${tdW}px;padding:0;"><button class="calc-btn ${cls}" data-val="${val}" style="${BTN_BEVEL}width:${btnW}px;color:${color};font-size:${fs};font-weight:bold;">${label}</button></td>`;
  const mem = (val: string) => btn(34, 'mem', val, val, 32, '#cc0000');
  const dig = (val: string, extraCls: string = '') => btn(35, extraCls ? `digit ${extraCls}` : 'digit', val, val, 33, '#0000ff');
  const redOp = (val: string, extraCls: string = '') => btn(35, extraCls ? `op ${extraCls}` : 'op', val, val, 33, '#cc0000');
  const rows = [
    `<td style="width:34px;padding:0;"><div id="calc-mem-indicator" style="width:32px;height:26px;border:1px inset #7f9db9;background-color:#ece9d8;box-sizing:border-box;display:flex;align-items:center;justify-content:center;font-weight:bold;color:#cc0000;font-size:11px;"></div></td>` +
      btn(70, 'op', 'Backspace', 'Backspace', 69, '#cc0000', '10.5px', 2) +
      btn(35, 'op', 'CE', 'CE', 33, '#cc0000') +
      btn(70, 'op', 'C', 'C', 69, '#cc0000', '10.5px', 2),
    `${mem('MC')}${dig('7')}${dig('8')}${dig('9')}${redOp('/')}${btn(35, 'op', 'sqrt', 'sqrt', 33, '#000080', '9.5px')}`,
    `${mem('MR')}${dig('4')}${dig('5')}${dig('6')}${redOp('*')}${btn(35, 'op', '%', '%', 33, '#000080')}`,
    `${mem('MS')}${dig('1')}${dig('2')}${dig('3')}${redOp('-')}${btn(35, 'op', '1/x', '1/x', 33, '#000080', '9.5px')}`,
    `${mem('M+')}${dig('0')}${btn(35, 'digit', '+/-', '+/-', 33, '#000080', '9.5px')}${dig('.', 'dot-key')}${redOp('+')}${redOp('=', 'equals')}`,
  ];
  return `<table class="calc-grid" style="display:table;table-layout:fixed;border-collapse:separate;border-spacing:3px;width:229px;"><colgroup><col style="width:34px;" />${'<col style="width:35px;" />'.repeat(5)}</colgroup>${rows.map(r => `<tr>${r}</tr>`).join('')}</table>`;
}

export function renderCalculatorHtml(
  mode: CalcViewMode = 'standard',
  base: CalcBaseMode = 'dec',
  angle: CalcAngleMode = 'deg'
): string {
  const isSci = mode === 'scientific';
  const widthPx = isSci ? 440 : 229;

  return `
    <div class="calc-container xp-calc-skin" data-calc-mode="${mode}" style="display:flex;flex-direction:column;height:100%;width:100%;padding:0;gap:0;background-color:#ece9d8;border:1px solid #ece9d8;box-sizing:border-box;position:relative;color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;overflow:hidden;">
      <div class="window-menubar" style="background-color:#ece9d8;position:relative;border-bottom:1px solid #d1cbba;height:22px;line-height:16px;padding:2px 6px;box-sizing:border-box;display:flex;align-items:center;justify-content:space-between;font-size:11px;">
        <div style="display:flex;gap:10px;align-items:center;">
          <span class="calc-menu-item" data-action="copy" style="cursor:pointer;padding:1px 3px;"><u>E</u>dit</span>
          <span class="calc-menu-item" data-action="toggle-mode" style="cursor:pointer;padding:1px 3px;"><u>V</u>iew</span>
          <span class="calc-menu-item" data-action="help" style="cursor:pointer;padding:1px 3px;"><u>H</u>elp</span>
        </div>
        <div style="display:flex;gap:2px;align-items:center;">
          <button id="calc-mode-std" data-mode="standard" style="padding:1px 6px;font-size:10px;cursor:pointer;border:1px solid #7f9db9;background-color:${!isSci ? '#0054e3' : '#ece9d8'};color:${!isSci ? '#ffffff' : '#334155'};font-weight:${!isSci ? 'bold' : 'normal'};">Std</button>
          <button id="calc-mode-sci" data-mode="scientific" style="padding:1px 6px;font-size:10px;cursor:pointer;border:1px solid #7f9db9;background-color:${isSci ? '#0054e3' : '#ece9d8'};color:${isSci ? '#ffffff' : '#334155'};font-weight:${isSci ? 'bold' : 'normal'};">Sci</button>
        </div>
      </div>
      <div style="padding:6px 6px 4px 6px;display:flex;flex-direction:column;align-items:center;justify-content:flex-start;flex:1;box-sizing:border-box;background-color:#ece9d8;position:relative;overflow:hidden;">
        <div style="margin:0 auto;display:flex;flex-direction:column;align-items:center;width:${widthPx}px;">
          <div id="calc-expr-history" style="width:100%;height:13px;color:#64748b;font-size:10px;text-align:right;padding:0 4px;box-sizing:border-box;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-variant-numeric:tabular-nums;"></div>
          <div class="calc-screen" id="calc-display" style="background-color:#ffffff;position:relative;border:2px inset #7f9db9;box-sizing:border-box;padding:2px 8px;font-family:DejaVu Sans Mono,monospace;font-size:13px;font-weight:normal;color:#000000;text-align:right;height:24px;min-height:24px;margin:1px auto 4px auto;width:100%;display:flex;align-items:center;justify-content:flex-end;font-variant-numeric:tabular-nums;">0.</div>
          ${isSci ? `<div id="calc-hex-row" style="width:100%;display:flex;gap:6px;margin-bottom:5px;font-size:10px;">
            <div style="flex:1;border:1px groove #ffffff;padding:2px 4px;display:flex;gap:6px;align-items:center;background:#ece9d8;">
              <label style="cursor:pointer;"><input type="radio" name="calc-base" value="hex" ${base === 'hex' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Hex</label>
              <label style="cursor:pointer;"><input type="radio" name="calc-base" value="dec" ${base === 'dec' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Dec</label>
              <label style="cursor:pointer;"><input type="radio" name="calc-base" value="oct" ${base === 'oct' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Oct</label>
              <label style="cursor:pointer;"><input type="radio" name="calc-base" value="bin" ${base === 'bin' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Bin</label>
            </div>
            <div style="flex:1;border:1px groove #ffffff;padding:2px 4px;display:flex;gap:6px;align-items:center;background:#ece9d8;">
              <label style="cursor:pointer;"><input type="radio" name="calc-angle" value="deg" ${angle === 'deg' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Deg</label>
              <label style="cursor:pointer;"><input type="radio" name="calc-angle" value="rad" ${angle === 'rad' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Rad</label>
              <label style="cursor:pointer;"><input type="radio" name="calc-angle" value="grad" ${angle === 'grad' ? 'checked' : ''} style="margin:0 2px 0 0;vertical-align:middle;" />Grad</label>
            </div>
          </div>` : ''}
          <div style="display:flex;gap:6px;width:100%;">${isSci ? renderSciKeypadHtml() : ''}${renderStdKeypadHtml()}</div>
        </div>
      </div>
    </div>
  `;
}

function normalizeOpForExpr(op: string): string {
  if (op === 'Mod') return '%';
  if (op === 'x^y') return '^';
  return op;
}

function detectRenderedCalcMode(root: ParentNode, fallbackMode: CalcViewMode): CalcViewMode {
  const container = root.querySelector('.calc-container');
  const explicitAttr =
    container && typeof container.getAttribute === 'function'
      ? container.getAttribute('data-calc-mode')
      : null;
  if (explicitAttr === 'scientific' || explicitAttr === 'standard') {
    return explicitAttr;
  }
  if (root.querySelector('#__hros_calc_probe_none__')) {
    return fallbackMode;
  }
  return root.querySelector(
    '#calc-hex-row, .calc-btn.sci, [data-val="sin"], [data-op="sin"], input[name="calc-base"]'
  )
    ? 'scientific'
    : 'standard';
}

export function bindCalculatorControls(body: HTMLElement, initialMode: CalcViewMode = 'standard'): void {
  const existingSt = CALC_SESSION_STATES.get(body);
  if (body.querySelector('#calc-display') && detectRenderedCalcMode(body, initialMode) !== initialMode) {
    const renderBase: CalcBaseMode = initialMode === 'standard' ? 'dec' : (existingSt?.currentBase || 'dec');
    const renderAngle: CalcAngleMode = existingSt?.currentAngle || 'deg';
    body.innerHTML = renderCalculatorHtml(initialMode, renderBase, renderAngle);
    solidifyDomSurfaces(body);
  }

  const display = body.querySelector('#calc-display') as HTMLElement | null;
  if (!display) return;

  const st: CalcSessionState = existingSt || {
    currentMode: initialMode,
    currentBase: 'dec',
    currentAngle: 'deg',
    displayValue: '0',
    numericOverride: null,
    previousValue: null,
    pendingOp: null,
    waitingForOperand: false,
    replaceOnDigit: false,
    historyText: '',
    memory: 0,
    lastAnswer: 0,
    exprBuffer: '',
    parenDepth: 0,
    justClosedParen: false,
  };
  st.currentMode = detectRenderedCalcMode(body, initialMode);
  if (st.currentMode === 'standard' && st.currentBase !== 'dec') {
    st.currentBase = 'dec';
  }
  CALC_SESSION_STATES.set(body, st);

  const historyEl = body.querySelector('#calc-expr-history') as HTMLElement | null;
  const memIndicator = body.querySelector('#calc-mem-indicator') as HTMLElement | null;

  const getScreenText = (): string => {
    if (!st.displayValue || st.displayValue === 'Error') return st.displayValue || '0.';
    if (st.currentBase === 'dec') {
      return st.displayValue.includes('.') || st.displayValue.includes('e') || st.displayValue.includes('E')
        ? st.displayValue
        : `${st.displayValue}.`;
    }
    return st.displayValue;
  };

  const updateDisplay = () => {
    display.textContent = getScreenText();
    if (historyEl) historyEl.textContent = st.historyText;
    if (memIndicator) memIndicator.textContent = st.memory !== 0 ? 'M' : '';
  };

  const parseCurrentValue = (): number => {
    if (st.numericOverride !== null && Number.isFinite(st.numericOverride)) {
      return st.numericOverride;
    }
    if (st.currentBase === 'hex') return parseInt(st.displayValue, 16) || 0;
    if (st.currentBase === 'oct') return parseInt(st.displayValue, 8) || 0;
    if (st.currentBase === 'bin') return parseInt(st.displayValue, 2) || 0;
    const parsed = parseFloat(st.displayValue);
    return Number.isFinite(parsed) ? parsed : 0;
  };

  const formatOperandForExpr = (val: number): string => {
    const s = String(val);
    return val < 0 ? `(${s})` : s;
  };

  const formatNumberForBase = (num: number, base: CalcBaseMode): string => {
    if (!Number.isFinite(num)) return 'Error';
    if (base === 'hex') return Math.trunc(num).toString(16).toUpperCase();
    if (base === 'oct') return Math.trunc(num).toString(8);
    if (base === 'bin') return Math.trunc(num).toString(2);
    return formatDecimalNumber(num);
  };

  const computeBinary = (a: number, b: number, op: string): number => {
    switch (op) {
      case '+': return a + b;
      case '-': return a - b;
      case '*': return a * b;
      case '/':
        if (b === 0) throw new Error('Divide by zero');
        return a / b;
      case '%':
      case 'Mod':
        if (b === 0) throw new Error('Divide by zero');
        return a % b;
      case 'x^y':
      case '^':
        return Math.pow(a, b);
      default:
        return b;
    }
  };

  const handleDigit = (digit: string) => {
    if (st.currentBase === 'bin' && digit !== '0' && digit !== '1') return;
    if (st.currentBase === 'oct' && (digit < '0' || digit > '7')) return;
    if (st.currentBase === 'dec' && (digit < '0' || digit > '9')) return;

    if (st.justClosedParen && st.parenDepth === 0) {
      st.exprBuffer = '';
      st.justClosedParen = false;
    } else if (st.justClosedParen && st.parenDepth > 0) {
      st.exprBuffer += '*';
      st.justClosedParen = false;
    }

    st.numericOverride = null;
    if (st.waitingForOperand || st.replaceOnDigit) {
      st.displayValue = digit;
      st.waitingForOperand = false;
      st.replaceOnDigit = false;
    } else if (st.displayValue === '0' || st.displayValue === 'Error') {
      st.displayValue = digit;
    } else if (st.displayValue === '-0') {
      st.displayValue = `-${digit}`;
    } else {
      st.displayValue += digit;
    }
    updateDisplay();
  };

  const handleDot = () => {
    if (st.currentBase !== 'dec') return;
    if (st.justClosedParen && st.parenDepth === 0) {
      st.exprBuffer = '';
      st.justClosedParen = false;
    } else if (st.justClosedParen && st.parenDepth > 0) {
      st.exprBuffer += '*';
      st.justClosedParen = false;
    }
    st.numericOverride = null;
    if (st.waitingForOperand || st.replaceOnDigit || st.displayValue === 'Error') {
      st.displayValue = '0.';
      st.waitingForOperand = false;
      st.replaceOnDigit = false;
    } else if (!st.displayValue.includes('.') && !/[eE]/.test(st.displayValue)) {
      st.displayValue += '.';
    }
    updateDisplay();
  };

  const insertConstantValue = (val: number) => {
    if (st.justClosedParen) {
      if (st.parenDepth === 0) {
        st.exprBuffer = '';
      } else {
        st.exprBuffer += '*';
      }
      st.justClosedParen = false;
    }
    st.numericOverride = val;
    st.displayValue = formatNumberForBase(val, st.currentBase);
    st.waitingForOperand = false;
    st.replaceOnDigit = true;
    updateDisplay();
  };

  const handleOpenParen = () => {
    if (st.exprBuffer.length === 0) {
      if (st.pendingOp && st.previousValue !== null) {
        st.exprBuffer = `${formatOperandForExpr(st.previousValue)}${normalizeOpForExpr(st.pendingOp)}(`;
        st.previousValue = null;
        st.pendingOp = null;
      } else if (!st.waitingForOperand && !st.replaceOnDigit && st.displayValue !== '0' && st.displayValue !== 'Error') {
        st.exprBuffer = `${formatOperandForExpr(parseCurrentValue())}*(`;
      } else {
        st.exprBuffer = '(';
      }
    } else if (st.justClosedParen) {
      st.exprBuffer += '*(';
      st.justClosedParen = false;
    } else if (!st.waitingForOperand) {
      st.exprBuffer += `${formatOperandForExpr(parseCurrentValue())}*(`;
    } else {
      st.exprBuffer += '(';
    }
    st.parenDepth++;
    st.numericOverride = null;
    st.waitingForOperand = true;
    st.replaceOnDigit = false;
    st.historyText = st.exprBuffer;
    updateDisplay();
  };

  const handleCloseParen = () => {
    if (st.parenDepth <= 0) return;
    if (st.displayValue === 'Error') {
      st.exprBuffer = '';
      st.parenDepth = 0;
      st.justClosedParen = false;
      st.waitingForOperand = true;
      st.replaceOnDigit = true;
      updateDisplay();
      return;
    }
    if (!st.waitingForOperand && !st.justClosedParen) {
      st.exprBuffer += formatOperandForExpr(parseCurrentValue());
    } else if (st.exprBuffer.endsWith('(')) {
      st.exprBuffer += formatOperandForExpr(parseCurrentValue());
    }
    st.exprBuffer += ')';
    st.parenDepth--;
    st.justClosedParen = true;
    st.waitingForOperand = true;
    st.replaceOnDigit = true;
    st.numericOverride = null;
    st.historyText = st.exprBuffer;
    if (st.parenDepth === 0) {
      const preview = evaluateMathExpression(st.exprBuffer, st.currentAngle);
      if (preview === 'Error') {
        st.displayValue = 'Error';
      } else {
        const val = Number(preview);
        st.lastAnswer = val;
        st.numericOverride = val;
        st.displayValue = formatNumberForBase(val, st.currentBase);
      }
    }
    updateDisplay();
  };

  const handleOperator = (op: string) => {
    if (st.displayValue === 'Error') return;
    if (
      (op === '+' || op === '-') &&
      st.currentBase === 'dec' &&
      !st.waitingForOperand &&
      !st.replaceOnDigit &&
      /[eE]$/.test(st.displayValue)
    ) {
      st.displayValue += op;
      updateDisplay();
      return;
    }
    if (st.parenDepth > 0 || st.exprBuffer.length > 0) {
      if (!st.justClosedParen && !st.waitingForOperand) {
        st.exprBuffer += formatOperandForExpr(parseCurrentValue());
      } else if (
        !st.justClosedParen &&
        st.waitingForOperand &&
        op === '-' &&
        st.exprBuffer.endsWith('(')
      ) {
        st.exprBuffer += '-';
        st.historyText = st.exprBuffer;
        updateDisplay();
        return;
      } else if (!st.justClosedParen && st.waitingForOperand && /[+\-*/%^]$/.test(st.exprBuffer)) {
        st.exprBuffer = st.exprBuffer.slice(0, -1);
      }
      st.exprBuffer += normalizeOpForExpr(op);
      st.justClosedParen = false;
      st.waitingForOperand = true;
      st.replaceOnDigit = false;
      st.numericOverride = null;
      st.historyText = st.exprBuffer;
      updateDisplay();
      return;
    }

    const cur = parseCurrentValue();
    if (
      st.previousValue === null &&
      st.pendingOp === null &&
      op === '-' &&
      st.displayValue === '0' &&
      !st.replaceOnDigit &&
      !st.waitingForOperand
    ) {
      st.previousValue = 0;
      st.pendingOp = '-';
      st.waitingForOperand = true;
      st.replaceOnDigit = false;
      st.numericOverride = null;
      st.historyText = '0 -';
      updateDisplay();
      return;
    }
    if (st.pendingOp && !st.waitingForOperand && st.previousValue !== null) {
      if ((op === 'x^y' || op === '^') && st.pendingOp === '-' && st.previousValue === 0) {
        st.exprBuffer = `-${formatOperandForExpr(cur)}^`;
        st.previousValue = null;
        st.pendingOp = null;
        st.waitingForOperand = true;
        st.replaceOnDigit = false;
        st.numericOverride = null;
        st.historyText = st.exprBuffer;
        updateDisplay();
        return;
      }
      try {
        const res = computeBinary(st.previousValue, cur, st.pendingOp);
        if (!Number.isFinite(res)) throw new Error('Overflow');
        st.lastAnswer = res;
        st.previousValue = res;
        st.numericOverride = res;
        st.displayValue = formatNumberForBase(res, st.currentBase);
      } catch (err) {
        console.debug('[Calculator] Binary operation error:', err);
        st.displayValue = 'Error';
        st.numericOverride = null;
        st.previousValue = null;
        st.pendingOp = null;
        updateDisplay();
        return;
      }
    } else {
      st.previousValue = cur;
    }
    st.pendingOp = op;
    st.waitingForOperand = true;
    st.replaceOnDigit = false;
    st.numericOverride = null;
    st.historyText = `${formatNumberForBase(st.previousValue, st.currentBase)} ${op}`;
    updateDisplay();
  };

  const handleEquals = () => {
    if (st.exprBuffer.length > 0) {
      let fullExpr = st.exprBuffer;
      if (!st.justClosedParen && !st.waitingForOperand) {
        fullExpr += formatOperandForExpr(parseCurrentValue());
      }
      let remParens = st.parenDepth;
      while (remParens > 0) {
        fullExpr += ')';
        remParens--;
      }
      const evalRes = evaluateMathExpression(fullExpr, st.currentAngle);
      if (evalRes === 'Error') {
        st.displayValue = 'Error';
        st.numericOverride = null;
        st.previousValue = null;
      } else {
        const num = Number(evalRes);
        st.lastAnswer = num;
        st.previousValue = num;
        st.numericOverride = num;
        st.displayValue = formatNumberForBase(num, st.currentBase);
      }
      st.historyText = `${fullExpr} =`;
      st.exprBuffer = '';
      st.parenDepth = 0;
      st.justClosedParen = false;
      st.pendingOp = null;
      st.waitingForOperand = true;
      st.replaceOnDigit = true;
      updateDisplay();
      return;
    }

    if (!st.pendingOp || st.previousValue === null) return;
    const cur = parseCurrentValue();
    try {
      const res = computeBinary(st.previousValue, cur, st.pendingOp);
      if (!Number.isFinite(res)) throw new Error('Overflow');
      st.lastAnswer = res;
      st.historyText = `${formatNumberForBase(st.previousValue, st.currentBase)} ${st.pendingOp} ${formatNumberForBase(cur, st.currentBase)} =`;
      st.numericOverride = res;
      st.displayValue = formatNumberForBase(res, st.currentBase);
      st.previousValue = res;
      st.pendingOp = null;
      st.waitingForOperand = true;
      st.replaceOnDigit = true;
    } catch (err) {
      console.debug('[Calculator] Equals error:', err);
      st.displayValue = 'Error';
      st.numericOverride = null;
      st.previousValue = null;
      st.pendingOp = null;
    }
    updateDisplay();
  };

  const handleClear = (all: boolean) => {
    st.displayValue = '0';
    st.numericOverride = null;
    st.replaceOnDigit = false;
    if (all) {
      st.previousValue = null;
      st.pendingOp = null;
      st.waitingForOperand = false;
      st.historyText = '';
      st.exprBuffer = '';
      st.parenDepth = 0;
      st.justClosedParen = false;
    }
    updateDisplay();
  };

  const handleBackspace = () => {
    if (st.waitingForOperand || st.replaceOnDigit) return;
    st.numericOverride = null;
    if (st.displayValue === 'Error') {
      st.displayValue = '0';
      updateDisplay();
      return;
    }
    const next = st.displayValue.length > 1 ? st.displayValue.slice(0, -1) : '0';
    if (!next || next === '-' || next === '+' || next === '-0' || /[eE][+-]?$/.test(next)) {
      const strippedExp = next.replace(/[eE][+-]?$/, '');
      st.displayValue =
        !strippedExp || strippedExp === '-' || strippedExp === '+' || strippedExp === '-0'
          ? '0'
          : strippedExp;
    } else {
      st.displayValue = next;
    }
    updateDisplay();
  };

  const popTrailingParenValue = (): number | null => {
    if (!st.justClosedParen || !st.exprBuffer.endsWith(')')) return null;
    if (st.parenDepth === 0) {
      const v = parseCurrentValue();
      st.exprBuffer = '';
      st.justClosedParen = false;
      return v;
    }
    let depth = 0;
    for (let i = st.exprBuffer.length - 1; i >= 0; i--) {
      if (st.exprBuffer[i] === ')') depth++;
      else if (st.exprBuffer[i] === '(') {
        depth--;
        if (depth === 0) {
          const group = st.exprBuffer.slice(i);
          const evalGroup = evaluateMathExpression(group, st.currentAngle);
          if (evalGroup === 'Error') throw new Error('Invalid group');
          st.exprBuffer = st.exprBuffer.slice(0, i);
          st.justClosedParen = false;
          st.historyText = st.exprBuffer;
          return Number(evalGroup);
        }
      }
    }
    return null;
  };

  const handleUnary = (fn: string) => {
    if (fn === 'pi') { insertConstantValue(Math.PI); return; }
    if (fn === 'e') { insertConstantValue(Math.E); return; }
    if (fn === 'Ans') { insertConstantValue(st.lastAnswer); return; }
    if (st.displayValue === 'Error') return;

    try {
      const poppedGroup = popTrailingParenValue();
      let cur = poppedGroup !== null ? poppedGroup : parseCurrentValue();
      switch (fn) {
        case '+/-':
        case '±':
          if (poppedGroup === null && !st.waitingForOperand && !st.replaceOnDigit && st.currentBase === 'dec') {
            if (st.displayValue === '0' || st.displayValue === '0.') {
              st.displayValue = '0';
            } else if (st.displayValue.startsWith('-')) {
              st.displayValue = st.displayValue.slice(1);
            } else {
              st.displayValue = `-${st.displayValue}`;
            }
            st.numericOverride = null;
            st.waitingForOperand = false;
            updateDisplay();
            return;
          }
          cur = cur === 0 ? 0 : -cur;
          break;
        case 'sqrt':
          if (cur < 0) throw new Error('Invalid input');
          cur = Math.sqrt(cur);
          break;
        case '1/x':
          if (cur === 0) throw new Error('Divide by zero');
          cur = 1 / cur;
          break;
        case '%':
          cur = st.previousValue !== null ? (st.previousValue * cur) / 100 : cur / 100;
          break;
        case 'x^2':
          cur = cur * cur;
          break;
        case 'x^3':
          cur = cur * cur * cur;
          break;
        case '10^x':
          cur = Math.pow(10, cur);
          break;
        case 'sin': {
          const rad = st.currentAngle === 'deg' ? (cur * Math.PI) / 180 : (st.currentAngle === 'grad' ? (cur * Math.PI) / 200 : cur);
          cur = Math.sin(rad);
          break;
        }
        case 'cos': {
          const rad = st.currentAngle === 'deg' ? (cur * Math.PI) / 180 : (st.currentAngle === 'grad' ? (cur * Math.PI) / 200 : cur);
          cur = Math.cos(rad);
          break;
        }
        case 'tan': {
          const rad = st.currentAngle === 'deg' ? (cur * Math.PI) / 180 : (st.currentAngle === 'grad' ? (cur * Math.PI) / 200 : cur);
          cur = Math.tan(rad);
          break;
        }
        case 'log':
          if (cur <= 0) throw new Error('Invalid input');
          cur = Math.log10(cur);
          break;
        case 'ln':
          if (cur <= 0) throw new Error('Invalid input');
          cur = Math.log(cur);
          break;
        case 'n!':
          cur = computeFactorial(cur);
          break;
      }
      if (!Number.isFinite(cur)) throw new Error('Overflow');
      st.numericOverride = cur;
      st.displayValue = formatNumberForBase(cur, st.currentBase);
      st.waitingForOperand = false;
      st.replaceOnDigit = fn !== '+/-' && fn !== '±';
    } catch (err) {
      console.debug('[Calculator] Unary operation error:', err);
      st.displayValue = 'Error';
      st.numericOverride = null;
      st.exprBuffer = '';
      st.parenDepth = 0;
      st.justClosedParen = false;
      st.pendingOp = null;
      st.previousValue = null;
      st.waitingForOperand = true;
      st.replaceOnDigit = true;
    }
    updateDisplay();
  };

  const handleBaseChange = (newBase: CalcBaseMode) => {
    if (newBase === st.currentBase) return;
    const cur = parseCurrentValue();
    st.currentBase = newBase;
    st.displayValue = formatNumberForBase(cur, newBase);
    updateDisplay();
  };

  const switchCalcMode = (nextMode: CalcViewMode) => {
    if (st.currentMode === nextMode) return;
    st.currentMode = nextMode;
    if (nextMode === 'standard' && st.currentBase !== 'dec') {
      handleBaseChange('dec');
    }
    const winEl = typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null;
    const wm = typeof window !== 'undefined' ? window.__hros_wm : null;
    if (winEl) {
      const newW = nextMode === 'scientific' ? 472 : 264;
      const newH = nextMode === 'scientific' ? 310 : 284;
      const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
      const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
      const win = wm ? wm.getWindow(AppId.Calculator) : undefined;
      const curX = win ? win.x : (parseInt(winEl.style.left, 10) || 180);
      const curY = win ? win.y : (parseInt(winEl.style.top, 10) || 100);
      const clamped = clampWindowToViewport(curX, curY, newW, newH, vw, vh);
      winEl.style.width = `${newW}px`;
      winEl.style.height = `${newH}px`;
      winEl.style.left = `${clamped.x}px`;
      winEl.style.top = `${clamped.y}px`;
      if (win) {
        win.width = newW;
        win.height = newH;
        win.x = clamped.x;
        win.y = clamped.y;
      }
    }
    body.innerHTML = renderCalculatorHtml(nextMode, st.currentBase, st.currentAngle);
    solidifyDomSurfaces(body);
    bindCalculatorControls(body, nextMode);
  };

  const handleViewToggle = () => {
    switchCalcMode(st.currentMode === 'standard' ? 'scientific' : 'standard');
  };

  updateDisplay();

  // Wire buttons
  body.querySelectorAll('.calc-btn').forEach(btn => {
    (btn as HTMLElement).onclick = (e) => {
      e.stopPropagation();
      const val = (btn as HTMLElement).getAttribute('data-val');
      if (!val) return;
      if (val === '(') {
        handleOpenParen();
      } else if (val === ')') {
        handleCloseParen();
      } else if (val === 'C_hex') {
        handleDigit('C');
      } else if (val === 'C') {
        handleClear(true);
      } else if (val === 'CE') {
        handleClear(false);
      } else if (val === 'Backspace') {
        handleBackspace();
      } else if (val === '=') {
        handleEquals();
      } else if (val === '.') {
        handleDot();
      } else if (/^[0-9A-F]$/.test(val)) {
        handleDigit(val);
      } else if (['+', '-', '*', '/', 'Mod', 'x^y'].includes(val)) {
        handleOperator(val);
      } else if (['MC', 'MR', 'MS', 'M+'].includes(val)) {
        if (val === 'MR') {
          insertConstantValue(st.memory);
          return;
        }
        const cur = parseCurrentValue();
        if (val === 'MC') st.memory = 0;
        else if (val === 'MS') st.memory = cur;
        else if (val === 'M+') st.memory += cur;
        updateDisplay();
      } else {
        handleUnary(val);
      }
    };
  });

  // Wire base and angle radio inputs
  body.querySelectorAll('input[name="calc-base"]').forEach(radio => {
    (radio as HTMLInputElement).onchange = () => {
      handleBaseChange((radio as HTMLInputElement).value as CalcBaseMode);
    };
  });
  body.querySelectorAll('input[name="calc-angle"]').forEach(radio => {
    (radio as HTMLInputElement).onchange = () => {
      st.currentAngle = (radio as HTMLInputElement).value as CalcAngleMode;
    };
  });

  const stdBtn = body.querySelector('#calc-mode-std') as HTMLElement | null;
  if (stdBtn) stdBtn.onclick = () => switchCalcMode('standard');
  const sciBtn = body.querySelector('#calc-mode-sci') as HTMLElement | null;
  if (sciBtn) sciBtn.onclick = () => switchCalcMode('scientific');

  // Wire Menu Bar
  body.querySelectorAll('.calc-menu-item').forEach(item => {
    (item as HTMLElement).onclick = () => {
      const action = item.getAttribute('data-action');
      const wm = typeof window !== 'undefined' ? window.__hros_wm : null;
      if (action === 'copy') {
        ClipboardManager.setText(st.displayValue);
        if (wm) wm.notify(`Copied ${st.displayValue} to clipboard`, 'info', 'Calculator');
      } else if (action === 'toggle-mode') {
        handleViewToggle();
      } else if (action === 'help') {
        if (wm) wm.notify('Standard & Scientific Calculator — Supports 0-9, A-F, (), operators, trig, logarithms, and base conversion.', 'info', 'Calculator Help');
      }
    };
  });

  // Keyboard shortcut routing
  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const wm = typeof window !== 'undefined' ? window.__hros_wm : null;
    if (wm && typeof wm.getActiveWindow === 'function' && wm.getActiveWindow()?.id !== AppId.Calculator) return;
    const winEl = typeof body.closest === 'function' ? body.closest('.window-frame') : null;
    if (winEl && !winEl.classList.contains('active')) return;

    const key = e.key;
    if (/^[0-9]$/.test(key)) {
      e.preventDefault();
      handleDigit(key);
    } else if (st.currentBase === 'hex' && /^[a-fA-F]$/.test(key)) {
      e.preventDefault();
      handleDigit(key.toUpperCase());
    } else if (key === '(' && st.currentMode === 'scientific') {
      e.preventDefault();
      handleOpenParen();
    } else if (key === ')' && st.currentMode === 'scientific') {
      e.preventDefault();
      handleCloseParen();
    } else if (['+', '-', '*', '/', '%'].includes(key)) {
      e.preventDefault();
      handleOperator(key);
    } else if (key === '^' && st.currentMode === 'scientific') {
      e.preventDefault();
      handleOperator('x^y');
    } else if (key === '.' || key === ',') {
      e.preventDefault();
      handleDot();
    } else if (key === 'Enter' || key === '=') {
      e.preventDefault();
      handleEquals();
    } else if (key === 'Backspace') {
      e.preventDefault();
      handleBackspace();
    } else if (key === 'Escape' || (st.currentBase !== 'hex' && (key === 'c' || key === 'C'))) {
      e.preventDefault();
      handleClear(true);
    } else if (st.currentBase === 'dec' && (key === 'e' || key === 'E') && !st.waitingForOperand && !st.replaceOnDigit && /^-?(?:\d+(?:\.\d*)?|\.\d+)$/.test(st.displayValue)) {
      e.preventDefault();
      st.numericOverride = null;
      st.displayValue += 'e';
      updateDisplay();
    } else if (st.currentBase !== 'hex' && (key === 'p' || key === 'P')) {
      e.preventDefault();
      handleUnary('pi');
    }
  };

  const prevHandler = CALC_KEYDOWN_HANDLERS.get(body);
  if (prevHandler && typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
    window.removeEventListener('keydown', prevHandler);
  }
  CALC_KEYDOWN_HANDLERS.set(body, handleKeyDown);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('keydown', handleKeyDown);
  }

  const winEl =
    (typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement | null) : null) ||
    (typeof window !== 'undefined' ? window.__hros_wm?.getWindow(AppId.Calculator)?.element : null) ||
    null;
  if (winEl) {
    WINDOW_CLOSE_HOOKS.set(winEl, () => {
      const activeH = CALC_KEYDOWN_HANDLERS.get(body);
      if (activeH) {
        if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
          window.removeEventListener('keydown', activeH);
        }
        CALC_KEYDOWN_HANDLERS.delete(body);
      }
      CALC_SESSION_STATES.delete(body);
      BOUND_DOM_ELEMENTS.delete(body);
      BOUND_DOM_ELEMENTS.delete(winEl);
      if (winEl.style) {
        winEl.style.width = '264px';
        winEl.style.height = '284px';
      }
      body.innerHTML = renderCalculatorHtml('standard');
      solidifyDomSurfaces(body);
    });
  }
}

export const CalculatorApp: AppDefinition = {
  id: AppId.Calculator,
  name: 'Calculator',
  subtitle: 'Scientific Math',
  category: 'Accessories',
  binaryPath: '/bin/calc.elf',
  iconSvg: SVG_ICONS.xpCalc || SVG_ICONS.xpTabCalc || SVG_ICONS.calculator,
  windowIconSvg: SVG_ICONS.calculator,
  iconBg: '#ea580c',
  iconGlow: '#888888',
  defaultWidth: 264,
  defaultHeight: 284,
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: 'Calculator',
  desktopShortcut: true,
  desktopShortcutLabel: 'Calculator',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #ece9d8; border: 2px solid #0054e3; border-top: 5px solid #245edb;"><span style="color:#e0432f;font-family:DejaVu Sans,sans-serif;font-size:10px;font-weight:bold;">±=</span><span style="display:none;">${SVG_ICONS.calculator}</span></div>`,
  cliAliases: ['calc', 'calc.elf', 'calculator'],
  hotkeys: ['F4', 'f4', '4', 'Digit4', 'Numpad4'],
  ctrlAltShortcut: 'c',
  renderStaticHtml: () => renderCalculatorHtml('standard'),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement) => bindCalculatorControls(bodyEl, 'standard'),
  launch: (wm) => {
    wm.openWindow({
      id: AppId.Calculator,
      appId: AppId.Calculator,
      binaryPath: '/bin/calc.elf',
      title: 'Calculator',
      iconSvg: SVG_ICONS.calculator,
      iconBg: '#ea580c',
      width: 264,
      height: 284,
      x: 180,
      y: 100,
      contentRenderer: (body) => {
        applySolidSurface(body, '#ece9d8');
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';

        if (!body.querySelector('#calc-display') || detectRenderedCalcMode(body, 'standard') !== 'standard') {
          body.innerHTML = renderCalculatorHtml('standard');
          solidifyDomSurfaces(body);
        }
        bindCalculatorControls(body, 'standard');
      }
    });
  }
};

if (typeof window !== 'undefined') {
  window.renderCalculatorHtml = renderCalculatorHtml;
  window.bindCalculatorControls = bindCalculatorControls;
}
