/**
 * Visual HR Studio 6.0 Theme Palette & Frame-0 Inline SVG Icon Set
 */

export const VS6_THEME_CONSTANTS = {
  IDE_TITLE_BASE: 'HR-Code 6.0',
  PROJECT_NAME: 'HRProject1',
  FORM_NAME: 'Form1',
  FORM_FILE: 'Form1.frm',
  CODE_FILE: 'Form1.hr',
  BG_SURFACE: '#d4d0c8',
  BG_LUNA: '#ece9d8',
  BG_MDI_WORKSPACE: '#9ea8b8',
  BG_FORM_DEFAULT: '#ece9d8',
  BG_CONTROL_BUTTON: '#f4f2e8',
  BG_CONTROL_PRIMARY: '#e3efff',
  BG_CONTROL_INPUT: '#ffffff',
  BG_CODE_CANVAS: '#ffffff',
  BG_GUTTER: '#e4e0d8',
  BG_BKPT_LINE: '#fee2e2',
  BG_EXEC_LINE: '#fef08a',
  BG_ACTIVE_LINE: '#eef6ff',
  BG_CONSOLE_CHROME: '#ece9d8',
  BG_CONSOLE_TAB_ACTIVE: '#316ac5',
  BG_CONSOLE_TAB_IDLE: '#e4e0d8',
  BG_WARN_BANNER: '#fef9c3',
  COLOR_NAVY_HEADER: '#000080',
  COLOR_COBALT_TITLE: '#0054e3',
  COLOR_BKPT_RED: '#dc2626',
  COLOR_EXEC_GOLD: '#eab308',
  BORDER_LIGHT: '#ffffff',
  BORDER_CONTROL: '#7f9db9',
  BORDER_TAB_IDLE: '#aca899',
  BORDER_TAB_ACTIVE: '#003c74',
  BORDER_DARK: '#808080',
  BORDER_DARKER: '#404040',
  INK_PRIMARY: '#0f172a',
  INK_ACCENT_BLUE: '#003c74',
  INK_INFO: '#0369a1',
  INK_MUTED: '#475569',
  INK_SUCCESS: '#15803d',
  INK_ERROR: '#b91c1c',
  INK_WARN: '#92400e',
  KERNEL_STATE_TRACED: 'TRACED (BKPT)',
  KERNEL_STATE_RUNNING: 'RUNNING',
} as const;

export const VS6_SVG_ICONS = {
  ideLogo: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="8,1 14.5,4.5 8,8 1.5,4.5" fill="#38bdf8" stroke="#0369a1" stroke-width="0.8"/><polygon points="1.5,4.5 8,8 8,15 1.5,11.5" fill="#0284c7" stroke="#075985" stroke-width="0.8"/><polygon points="14.5,4.5 14.5,11.5 8,15 8,8" fill="#0369a1" stroke="#0c4a6e" stroke-width="0.8"/></svg>`,
  newForm: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="2" y="2" width="12" height="12" fill="#ece9d8" stroke="#000080" stroke-width="1"/><rect x="2" y="2" width="12" height="3" fill="#000080"/><line x1="11" y1="9" x2="11" y2="13" stroke="#16a34a" stroke-width="1.8"/><line x1="9" y1="11" x2="13" y2="11" stroke="#16a34a" stroke-width="1.8"/></svg>`,
  openFile: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="2,3 6,3 8,5 14,5 14,13 2,13" fill="#f59e0b" stroke="#b45309" stroke-width="0.8"/><polygon points="2,13 5,7 15,7 13,13" fill="#fbbf24" stroke="#b45309" stroke-width="0.8"/></svg>`,
  formatCode: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1.5" y="1.5" width="13" height="13" fill="#ffffff" stroke="#475569" stroke-width="1"/><line x1="3.5" y1="4.2" x2="12.5" y2="4.2" stroke="#0f172a" stroke-width="1.3"/><line x1="6.5" y1="7" x2="12.5" y2="7" stroke="#0369a1" stroke-width="1.3"/><line x1="6.5" y1="9.8" x2="11.5" y2="9.8" stroke="#0369a1" stroke-width="1.3"/><line x1="3.5" y1="12.4" x2="10.5" y2="12.4" stroke="#0f172a" stroke-width="1.3"/><polygon points="3.2,6.4 5.6,8.4 3.2,10.4" fill="#16a34a"/></svg>`,
  saveDisk: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="2" y="1" width="12" height="14" rx="1" fill="#2563eb" stroke="#1e3a8a" stroke-width="1"/><rect x="4" y="1" width="8" height="5" fill="#cbd5e1"/><rect x="9" y="2" width="2" height="3" fill="#1e293b"/><rect x="4" y="8" width="8" height="7" fill="#ffffff"/><line x1="6" y1="10" x2="10" y2="10" stroke="#dc2626" stroke-width="1"/></svg>`,
  exportPackage: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="8,1 14,4 14,11 8,14 2,11 2,4" fill="#0369a1" stroke="#075985" stroke-width="1"/><line x1="8" y1="1" x2="8" y2="14" stroke="#075985" stroke-width="0.8"/><polygon points="8,5 11,8 9,8 9,11 7,11 7,8 5,8" fill="#ffffff"/></svg>`,
  usbStick: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="2" y="5" width="9" height="6" rx="1" fill="#0284c7" stroke="#0369a1" stroke-width="1"/><rect x="11" y="6" width="4" height="4" fill="#94a3b8" stroke="#475569" stroke-width="0.8"/><rect x="12" y="7" width="1" height="1" fill="#000000"/><rect x="12" y="8" width="1" height="1" fill="#000000"/></svg>`,
  cloudUpload: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="5" cy="8.5" r="3" fill="#38bdf8" stroke="#0284c7" stroke-width="1"/><circle cx="8.5" cy="6.8" r="3.8" fill="#38bdf8" stroke="#0284c7" stroke-width="1"/><circle cx="11.8" cy="8.8" r="2.7" fill="#38bdf8" stroke="#0284c7" stroke-width="1"/><rect x="4.5" y="8" width="7.8" height="3.5" fill="#38bdf8"/><polygon points="8,5.5 10.8,8.8 9,8.8 9,12.5 7,12.5 7,8.8 5.2,8.8" fill="#ffffff"/></svg>`,
  playStart: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="3.5,2 13.8,8 3.5,14" fill="#16a34a" stroke="#14532d" stroke-width="1.1"/></svg>`,
  pauseBreak: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="3.5" y="2.5" width="3.4" height="11" fill="#0284c7" stroke="#075985" stroke-width="0.9"/><rect x="9.1" y="2.5" width="3.4" height="11" fill="#0284c7" stroke="#075985" stroke-width="0.9"/></svg>`,
  stopEnd: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="3" y="3" width="10" height="10" fill="#dc2626" stroke="#7f1d1d" stroke-width="1.1"/></svg>`,
  breakpointHand: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="8" cy="8" r="5.6" fill="#dc2626" stroke="#7f1d1d" stroke-width="1.2"/><circle cx="6.2" cy="6.2" r="1.5" fill="#fecaca"/></svg>`,
  stepInto: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><line x1="3" y1="3" x2="13" y2="3" stroke="#475569" stroke-width="1.5"/><line x1="8" y1="5" x2="8" y2="10.2" stroke="#0284c7" stroke-width="2"/><polygon points="8,14 4.2,9.5 11.8,9.5" fill="#0284c7"/></svg>`,
  stepOver: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polyline points="2.5,11 2.5,4.2 11.5,4.2 11.5,8.8" fill="none" stroke="#0284c7" stroke-width="1.9"/><polygon points="11.5,12.8 7.8,8.5 15.2,8.5" fill="#0284c7"/><rect x="5.2" y="10.5" width="4.2" height="2.6" fill="#475569"/></svg>`,
  viewForm: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="2" y="2" width="12" height="12" fill="#ece9d8" stroke="#000080" stroke-width="1"/><rect x="2" y="2" width="12" height="3" fill="#000080"/><circle cx="5" cy="8" r="0.8" fill="#475569"/><circle cx="9" cy="8" r="0.8" fill="#475569"/><circle cx="5" cy="11" r="0.8" fill="#475569"/><circle cx="9" cy="11" r="0.8" fill="#475569"/></svg>`,
  viewCode: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="2" y="1" width="12" height="14" fill="#ffffff" stroke="#475569" stroke-width="1"/><polyline points="6,6 4,8 6,10" fill="none" stroke="#0369a1" stroke-width="1.4"/><polyline points="10,6 12,8 10,10" fill="none" stroke="#0369a1" stroke-width="1.4"/><line x1="9" y1="5" x2="7" y2="11" stroke="#2563eb" stroke-width="1.2"/></svg>`,
  toolPointer: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="2,1 2,13 6,10 9,14 11,13 8,9 12,9" fill="#000000" stroke="#ffffff" stroke-width="0.8"/></svg>`,
  toolPicture: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="2" width="14" height="12" fill="#ffffff" stroke="#7f9db9" stroke-width="1"/><circle cx="5" cy="6" r="1.5" fill="#f59e0b"/><polygon points="2,13 7,7 11,11 14,8 14,13" fill="#10b981"/></svg>`,
  toolLabel: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polyline points="3.5,13 8,3 12.5,13" fill="none" stroke="#000080" stroke-width="2.1"/><line x1="5" y1="9.8" x2="11" y2="9.8" stroke="#000080" stroke-width="1.8"/></svg>`,
  toolTextBox: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="3" width="14" height="10" fill="#ffffff" stroke="#7f9db9" stroke-width="1"/><line x1="3" y1="6.5" x2="9" y2="6.5" stroke="#0f172a" stroke-width="1.4"/><line x1="3" y1="9.5" x2="8" y2="9.5" stroke="#475569" stroke-width="1.4"/><line x1="12" y1="4.8" x2="12" y2="11.2" stroke="#000000" stroke-width="1.2"/></svg>`,
  toolFrame: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="4" width="14" height="11" fill="none" stroke="#808080" stroke-width="1"/><rect x="2" y="2" width="6" height="4" fill="#d4d0c8"/><line x1="3" y1="4" x2="7" y2="4" stroke="#000080" stroke-width="1.5"/></svg>`,
  toolButton: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="3" width="14" height="10" rx="1" fill="#ece9d8" stroke="#707070" stroke-width="1"/><rect x="2" y="4" width="12" height="1" fill="#ffffff"/><rect x="4" y="7" width="8" height="2" fill="#000080"/></svg>`,
  toolCheckBox: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="3" width="9" height="9" fill="#ffffff" stroke="#7f9db9" stroke-width="1"/><polyline points="3,7 5,10 9,4" fill="none" stroke="#16a34a" stroke-width="1.8"/><line x1="12" y1="5" x2="15" y2="5" stroke="#000000" stroke-width="1"/><line x1="12" y1="9" x2="15" y2="9" stroke="#000000" stroke-width="1"/></svg>`,
  toolOption: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="5" cy="8" r="4.5" fill="#ffffff" stroke="#7f9db9" stroke-width="1"/><circle cx="5" cy="8" r="2" fill="#000080"/><line x1="11" y1="5" x2="15" y2="5" stroke="#000000" stroke-width="1"/><line x1="11" y1="9" x2="15" y2="9" stroke="#000000" stroke-width="1"/></svg>`,
  toolComboBox: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="4" width="14" height="8" fill="#ffffff" stroke="#7f9db9" stroke-width="1"/><rect x="10" y="4" width="5" height="8" fill="#ece9d8" stroke="#7f9db9" stroke-width="0.8"/><polygon points="12.5,7 11,9 14,9" fill="#000000"/></svg>`,
  toolListBox: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="2" width="14" height="12" fill="#ffffff" stroke="#7f9db9" stroke-width="1"/><line x1="3" y1="5" x2="10" y2="5" stroke="#000080" stroke-width="1.2"/><line x1="3" y1="8" x2="9" y2="8" stroke="#475569" stroke-width="1"/><line x1="3" y1="11" x2="11" y2="11" stroke="#475569" stroke-width="1"/><rect x="12" y="2" width="3" height="12" fill="#ece9d8"/></svg>`,
  toolTimer: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="8" cy="9" r="6" fill="#ffffff" stroke="#0f172a" stroke-width="1.2"/><polyline points="8,5 8,9 11,9" fill="none" stroke="#dc2626" stroke-width="1.2"/><rect x="7" y="1" width="2" height="2" fill="#0f172a"/></svg>`,
  toolCounter: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="3" width="14" height="10" rx="1" fill="#0f172a" stroke="#38bdf8" stroke-width="1"/><rect x="4" y="5.5" width="3.2" height="5" fill="none" stroke="#4ade80" stroke-width="1.3"/><line x1="10.5" y1="5.2" x2="10.5" y2="10.8" stroke="#4ade80" stroke-width="1.5"/></svg>`,
  toolGauge: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="1" y="4" width="14" height="8" rx="1" fill="#ffffff" stroke="#334155" stroke-width="1"/><rect x="2" y="5" width="3" height="6" fill="#0054e3"/><rect x="6" y="5" width="3" height="6" fill="#0054e3"/><rect x="10" y="5" width="3" height="6" fill="#0054e3"/></svg>`,
  gutterBreakpoint: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="10" height="10" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="6" cy="6" r="5" fill="#dc2626" stroke="#7f1d1d" stroke-width="1"/><circle cx="4.5" cy="4.5" r="1.5" fill="#fca5a5"/></svg>`,
  gutterExecArrow: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="11" height="11" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="1,4 6,4 6,1 11,6 6,11 6,8 1,8" fill="#facc15" stroke="#000000" stroke-width="1"/></svg>`,
  compileCheck: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="13" height="13" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="8,1.5 14,4.8 14,11.2 8,14.5 2,11.2 2,4.8" fill="none" stroke="#003399" stroke-width="1.4"/><polyline points="5,8.2 7.2,10.5 11.4,5.8" fill="none" stroke="#16a34a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  autoSpark: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M7 1.2L8.4 5.6L12.8 7L8.4 8.4L7 12.8L5.6 8.4L1.2 7L5.6 5.6Z" fill="none" stroke="#334155" stroke-width="1.2" stroke-linejoin="round"/></svg>`,
  addFn: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M6.5 2.5C5 2.5 4.2 3.3 4.2 4.8V11.5M2.5 6.5H6.5" fill="none" stroke="#334155" stroke-width="1.3" stroke-linecap="round"/><path d="M10.2 5.2V10.8M7.4 8H13" fill="none" stroke="#16a34a" stroke-width="1.4" stroke-linecap="round"/></svg>`,
  findGlass: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="6" cy="6" r="4" fill="none" stroke="#334155" stroke-width="1.4"/><line x1="9" y1="9" x2="12.6" y2="12.6" stroke="#334155" stroke-width="1.5" stroke-linecap="round"/></svg>`,
  rawToggle: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><line x1="2" y1="3.5" x2="12" y2="3.5" stroke="#334155" stroke-width="1.3" stroke-linecap="round"/><line x1="2" y1="7" x2="9.5" y2="7" stroke="#334155" stroke-width="1.3" stroke-linecap="round"/><line x1="2" y1="10.5" x2="11" y2="10.5" stroke="#334155" stroke-width="1.3" stroke-linecap="round"/></svg>`,
  closeX: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="10" height="10" style="display:inline-block;vertical-align:middle;pointer-events:none;"><line x1="2.5" y1="2.5" x2="9.5" y2="9.5" stroke="#334155" stroke-width="1.6" stroke-linecap="round"/><line x1="9.5" y1="2.5" x2="2.5" y2="9.5" stroke="#334155" stroke-width="1.6" stroke-linecap="round"/></svg>`,
  closeXWhite: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="10" height="10" style="display:inline-block;vertical-align:middle;pointer-events:none;"><line x1="2.5" y1="2.5" x2="9.5" y2="9.5" stroke="#ffffff" stroke-width="1.8" stroke-linecap="round"/><line x1="9.5" y1="2.5" x2="2.5" y2="9.5" stroke="#ffffff" stroke-width="1.8" stroke-linecap="round"/></svg>`,
  chevronUp: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="10" height="10" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polyline points="2.5,7.8 6,4.2 9.5,7.8" fill="none" stroke="#334155" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  chevronDown: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="10" height="10" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polyline points="2.5,4.2 6,7.8 9.5,4.2" fill="none" stroke="#334155" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  folderUp: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M1.5 3.5H5.2L6.6 5H12.5V11.5H1.5Z" fill="#fde68a" stroke="#92400e" stroke-width="1.1" stroke-linejoin="round"/><polyline points="4.8,8.5 7,6.2 9.2,8.5" fill="none" stroke="#15803d" stroke-width="1.4" stroke-linecap="round"/><line x1="7" y1="6.5" x2="7" y2="10.3" stroke="#15803d" stroke-width="1.4" stroke-linecap="round"/></svg>`,
  folderPlus: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M1.5 3.5H5.2L6.6 5H12.5V11.5H1.5Z" fill="#fde68a" stroke="#92400e" stroke-width="1.1" stroke-linejoin="round"/><line x1="7" y1="6.3" x2="7" y2="10.1" stroke="#003c74" stroke-width="1.4" stroke-linecap="round"/><line x1="5.1" y1="8.2" x2="8.9" y2="8.2" stroke="#003c74" stroke-width="1.4" stroke-linecap="round"/></svg>`,
  filePlus: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M3 1.5H8.5L11.2 4.2V12.5H3Z" fill="#ffffff" stroke="#475569" stroke-width="1.2" stroke-linejoin="round"/><line x1="7" y1="6.2" x2="7" y2="10.2" stroke="#16a34a" stroke-width="1.4" stroke-linecap="round"/><line x1="5" y1="8.2" x2="9" y2="8.2" stroke="#16a34a" stroke-width="1.4" stroke-linecap="round"/></svg>`,
  trashDel: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><line x1="2.2" y1="3.6" x2="11.8" y2="3.6" stroke="#991b1b" stroke-width="1.3" stroke-linecap="round"/><path d="M5 3.6V2.2H9V3.6M3.5 3.6L4.1 12H9.9L10.5 3.6" fill="none" stroke="#991b1b" stroke-width="1.3" stroke-linejoin="round"/></svg>`,
  renameEdit: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="11" height="11" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M2.2 11.8L4.9 11.1L11.4 4.6L9.4 2.6L2.9 9.1Z" fill="none" stroke="#334155" stroke-width="1.3" stroke-linejoin="round"/></svg>`,
  webGlobe: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><circle cx="7" cy="7" r="5.2" fill="none" stroke="#0f2b5b" stroke-width="1.2"/><ellipse cx="7" cy="7" rx="2.5" ry="5.2" fill="none" stroke="#0f2b5b" stroke-width="1.1"/><line x1="2" y1="7" x2="12" y2="7" stroke="#0f2b5b" stroke-width="1.1"/></svg>`,
  microchip: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="3.5" y="3.5" width="7" height="7" rx="1" fill="none" stroke="#334155" stroke-width="1.2"/><rect x="5.5" y="5.5" width="3" height="3" fill="#334155"/><path d="M5.2 1.2V3.5M8.8 1.2V3.5M5.2 10.5V12.8M8.8 10.5V12.8M1.2 5.2H3.5M1.2 8.8H3.5M10.5 5.2H12.8M10.5 8.8H12.8" stroke="#334155" stroke-width="1.1" stroke-linecap="round"/></svg>`,
  starFav: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="10" height="10" style="display:inline-block;vertical-align:middle;pointer-events:none;"><polygon points="6,1 7.5,4.2 11,4.6 8.4,7 9.1,10.5 6,8.8 2.9,10.5 3.6,7 1,4.6 4.5,4.2" fill="#f59e0b" stroke="#b45309" stroke-width="0.7"/></svg>`,
} as const;

export enum VsControlKind {
  Pointer = 'pointer',
  CommandButton = 'button',
  Label = 'label',
  TextBox = 'textbox',
  CounterDisplay = 'counter',
  ProgressBar = 'progress',
  CheckBox = 'checkbox',
  OptionButton = 'option',
  ComboBox = 'combobox',
  ListBox = 'listbox',
  Frame = 'frame',
  PictureBox = 'picture',
  Timer = 'timer',
}

export interface VsFormControl {
  id: string;
  name: string;
  kind: VsControlKind;
  caption: string;
  x: number;
  y: number;
  width: number;
  height: number;
  bgColor: string;
  fgColor: string;
  hrHandlerName: string;
  deltaValue?: number;
}

export interface VsFormModel {
  appId: string;
  title: string;
  subtitle: string;
  category: string;
  width: number;
  height: number;
  canvasWidth: number;
  canvasHeight: number;
  bgColor: string;
  selectedControlId: string;
  selectedControlIds?: string[];
  controls: VsFormControl[];
  removedControlIds?: string[];
}

export function getSelectedControlIds(form: VsFormModel): string[] {
  const validIds = new Set(form.controls.map(c => c.id));
  const raw =
    Array.isArray(form.selectedControlIds) && form.selectedControlIds.length > 0
      ? form.selectedControlIds.filter(id => validIds.has(id))
      : [];
  if (raw.length > 0) return Array.from(new Set(raw));
  if (form.selectedControlId && form.selectedControlId !== 'Form1' && validIds.has(form.selectedControlId)) {
    return [form.selectedControlId];
  }
  return [];
}

export function findHrHandlerLine(sourceCode: string, fnName: string): number | null {
  if (!fnName || !sourceCode) return null;
  const escaped = fnName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`^\\s*(?:pub\\s+)?cook\\s+${escaped}\\b`);
  const lines = sourceCode.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (re.test(lines[i])) return i + 1;
  }
  return null;
}

export function renameControlReferencesInHrSource(
  sourceCode: string,
  oldId: string,
  newId: string,
  oldHandler?: string,
  newHandler?: string
): string {
  let out = sourceCode || '';
  if (oldId && newId && oldId !== newId) {
    const escOldId = oldId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(`\\{\\{${escOldId}\\}\\}`, 'g'), `{{${newId}}}`);
    out = out.replace(new RegExp(`getElementById\\((['"])${escOldId}\\1\\)`, 'g'), `getElementById($1${newId}$1)`);
  }
  if (oldHandler && newHandler && oldHandler !== newHandler) {
    if (findHrHandlerLine(out, oldHandler) !== null && findHrHandlerLine(out, newHandler) === null) {
      const escOldFn = oldHandler.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      out = out.replace(new RegExp(`(\\bcook\\s+)${escOldFn}\\b`), `$1${newHandler}`);
      out = out.replace(new RegExp(`invokeHr(?:Call)?\\((['"])${escOldFn}\\1`, 'g'), m =>
        m.replace(oldHandler, newHandler)
      );
    }
  }
  return out;
}

export function createDefaultVsFormModel(): VsFormModel {
  return {
    appId: 'hr_counter',
    title: 'HR Counter',
    subtitle: 'Visual Form + HR Code-Behind',
    category: 'Utilities',
    width: 420,
    height: 310,
    canvasWidth: 344,
    canvasHeight: 204,
    bgColor: VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
    selectedControlId: 'btn-inc',
    removedControlIds: [],
    controls: [
      {
        id: 'lbl-title',
        name: 'lblTitle',
        kind: VsControlKind.Label,
        caption: 'Counter',
        x: 20,
        y: 12,
        width: 304,
        height: 22,
        bgColor: VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
        fgColor: VS6_THEME_CONSTANTS.INK_ACCENT_BLUE,
        hrHandlerName: 'lblTitle_Click',
      },
      {
        id: 'count-val',
        name: 'txtCountDisplay',
        kind: VsControlKind.CounterDisplay,
        caption: '0',
        x: 20,
        y: 40,
        width: 304,
        height: 64,
        bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_INPUT,
        fgColor: VS6_THEME_CONSTANTS.COLOR_COBALT_TITLE,
        hrHandlerName: 'txtCountDisplay_Click',
      },
      {
        id: 'btn-dec',
        name: 'CommandDec',
        kind: VsControlKind.CommandButton,
        caption: '- Decrement',
        x: 20,
        y: 116,
        width: 96,
        height: 30,
        bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
        fgColor: VS6_THEME_CONSTANTS.INK_ERROR,
        hrHandlerName: 'CommandDec_Click',
        deltaValue: -1,
      },
      {
        id: 'btn-rst',
        name: 'CommandReset',
        kind: VsControlKind.CommandButton,
        caption: 'Reset',
        x: 124,
        y: 116,
        width: 96,
        height: 30,
        bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
        fgColor: VS6_THEME_CONSTANTS.INK_PRIMARY,
        hrHandlerName: 'CommandReset_Click',
        deltaValue: 0,
      },
      {
        id: 'btn-inc',
        name: 'CommandInc',
        kind: VsControlKind.CommandButton,
        caption: '+ Increment',
        x: 228,
        y: 116,
        width: 96,
        height: 30,
        bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_PRIMARY,
        fgColor: VS6_THEME_CONSTANTS.INK_ACCENT_BLUE,
        hrHandlerName: 'CommandInc_Click',
        deltaValue: 1,
      },
      {
        id: 'btn-save-vfs',
        name: 'CommandSaveVfs',
        kind: VsControlKind.CommandButton,
        caption: 'Save State',
        x: 20,
        y: 154,
        width: 148,
        height: 26,
        bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
        fgColor: VS6_THEME_CONSTANTS.INK_PRIMARY,
        hrHandlerName: 'CommandSaveVfs_Click',
      },
      {
        id: 'btn-notify',
        name: 'CommandNotify',
        kind: VsControlKind.CommandButton,
        caption: 'Send Notification',
        x: 176,
        y: 154,
        width: 148,
        height: 26,
        bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
        fgColor: VS6_THEME_CONSTANTS.INK_PRIMARY,
        hrHandlerName: 'CommandNotify_Click',
      },
    ],
  };
}

export function ensureCodeBehindHandler(
  form: VsFormModel,
  control: VsFormControl,
  currentSource: string
): { updatedSource: string; handlerLine: number; firstBodyLine: number } {
  const fnName = control.hrHandlerName || `${control.name}_Click`;
  const lines = (currentSource || '').replace(/\r\n/g, '\n').split('\n');
  const existingIdx = lines.findIndex(l => l.includes(`cook ${fnName}`));
  if (existingIdx !== -1) {
    const handlerLine = existingIdx + 1;
    const firstBodyLine = Math.min(lines.length, handlerLine + 1);
    return { updatedSource: currentSource, handlerLine, firstBodyLine };
  }

  const hrBrace = (raw: string): string => `{{${String(raw || '').replace(/\{\{|\}\}/g, '')}}}`;
  const hasStateCount = /\bstate_count\b/.test(currentSource || '');
  let bodyLines: string[];
  if (hasStateCount && control.deltaValue === 1) {
    bodyLines = [
      `~//~ Event Handler for ${control.name} (${control.id})`,
      `cook ${fnName} |$_$ sender| ~> d-_-b {uwu}`,
      `  jk next_val ~> state_count +_+ 1 >_<`,
      `  state_count ~> next_val >_<`,
      `  ui_set_text ${hrBrace('count-val')} / state_count // >_<`,
      `  cooked state_count >_<`,
      `{owo}`,
    ];
  } else if (hasStateCount && control.deltaValue === -1) {
    bodyLines = [
      `~//~ Event Handler for ${control.name} (${control.id})`,
      `cook ${fnName} |$_$ sender| ~> d-_-b {uwu}`,
      `  jk next_val ~> state_count -_- 1 >_<`,
      `  state_count ~> next_val >_<`,
      `  ui_set_text ${hrBrace('count-val')} / state_count // >_<`,
      `  cooked state_count >_<`,
      `{owo}`,
    ];
  } else if (hasStateCount && control.deltaValue === 0) {
    bodyLines = [
      `~//~ Event Handler for ${control.name} (${control.id})`,
      `cook ${fnName} |$_$ sender| ~> d-_-b {uwu}`,
      `  state_count ~> 0 >_<`,
      `  ui_set_text ${hrBrace('count-val')} / 0 // >_<`,
      `  cooked 0 >_<`,
      `{owo}`,
    ];
  } else if (control.kind === VsControlKind.Timer) {
    bodyLines = hasStateCount
      ? [
          `~//~ Timer Tick Handler for ${control.name} (${control.id})`,
          `cook ${fnName} |d-_-b tick| ~> d-_-b {uwu}`,
          `  state_count ~> state_count +_+ 1 >_<`,
          `  ui_set_text ${hrBrace('count-val')} / state_count // >_<`,
          `  cooked state_count >_<`,
          `{owo}`,
        ]
      : [
          `~//~ Timer Tick Handler for ${control.name} (${control.id})`,
          `cook ${fnName} |d-_-b tick| ~> d-_-b {uwu}`,
          `  ngl tick >_<`,
          `  cooked tick >_<`,
          `{owo}`,
        ];
  } else if (control.kind === VsControlKind.CheckBox || control.kind === VsControlKind.OptionButton) {
    bodyLines = [
      `~//~ Toggle Handler for ${control.name} (${control.id})`,
      `cook ${fnName} |d-_-b checked| ~> d-_-b {uwu}`,
      `  ui_notify ${hrBrace(`${control.caption} toggled`)} // >_<`,
      `  cooked checked >_<`,
      `{owo}`,
    ];
  } else if (
    control.kind === VsControlKind.TextBox ||
    control.kind === VsControlKind.ComboBox ||
    control.kind === VsControlKind.ListBox
  ) {
    bodyLines = [
      `~//~ Change Handler for ${control.name} (${control.id})`,
      `cook ${fnName} |d-_-b value| ~> d-_-b {uwu}`,
      `  ngl value >_<`,
      `  cooked value >_<`,
      `{owo}`,
    ];
    } else {
    const displayTarget = form.controls.find(
      c =>
        c.id !== control.id &&
        (c.kind === VsControlKind.CounterDisplay ||
          c.kind === VsControlKind.Label ||
          c.kind === VsControlKind.ProgressBar)
    );
    bodyLines = displayTarget
      ? [
          `~//~ Event Handler for ${control.name} (${control.id})`,
          `cook ${fnName} |d-_-b arg| ~> d-_-b {uwu}`,
          `  ui_set_text ${hrBrace(displayTarget.id)} / arg // >_<`,
          `  cooked arg >_<`,
          `{owo}`,
        ]
      : [
          `~//~ Event Handler for ${control.name} (${control.id})`,
          `cook ${fnName} |d-_-b arg| ~> d-_-b {uwu}`,
          `  ui_notify ${hrBrace(`${control.caption} dispatched via HR Server`)} // >_<`,
          `  cooked arg >_<`,
          `{owo}`,
        ];
  }

  const trimmed = (currentSource || '').trimEnd();
  const updatedSource = `${trimmed}\n\n${bodyLines.join('\n')}\n`;
  const newLines = updatedSource.split('\n');
  const newIdx = newLines.findIndex(l => l.includes(`cook ${fnName}`));
  const handlerLine = newIdx !== -1 ? newIdx + 1 : newLines.length - 4;
  return {
    updatedSource,
    handlerLine,
    firstBodyLine: handlerLine + 1,
  };
}

export function syncFormModelFromHrSource(form: VsFormModel, sourceCode: string): void {
  const appMatch = sourceCode.match(/\bapp\s+([a-zA-Z0-9_-]+)/);
  if (!appMatch) {
    form.appId = 'hr_script';
    form.title = 'HR Script';
    form.subtitle = 'Standalone HR-Lang Program';
    form.category = 'Development';
    form.width = 420;
    form.height = 300;
    form.canvasWidth = 340;
    form.canvasHeight = 204;
    form.bgColor = VS6_THEME_CONSTANTS.BG_FORM_DEFAULT;
    form.controls = [];
    form.removedControlIds = [];
    form.selectedControlId = 'Form1';
    return;
  }
  const appId = appMatch[1];
  if (appId === 'hr_counter') {
    const def = createDefaultVsFormModel();
    Object.assign(form, def);
    return;
  }
  const nameMatch = sourceCode.match(/name\s*:\s*"([^"]+)"/);
  const subMatch = sourceCode.match(/subtitle\s*:\s*"([^"]+)"/);
  const catMatch = sourceCode.match(/category\s*:\s*"([^"]+)"/);
  const wMatch = sourceCode.match(/width\s*:\s*(\d+)/);
  const hMatch = sourceCode.match(/height\s*:\s*(\d+)/);
  form.appId = appId;
  form.title = nameMatch ? nameMatch[1] : appId;
  form.subtitle = subMatch ? subMatch[1] : 'HR-OS Application';
  form.category = catMatch ? catMatch[1] : 'Utilities';
  form.width = wMatch ? parseInt(wMatch[1], 10) : 480;
  form.height = hMatch ? parseInt(hMatch[1], 10) : 380;
  form.canvasWidth = Math.max(240, Math.min(480, form.width - 144));
  form.canvasHeight = Math.max(160, Math.min(320, form.height - 168));
  form.bgColor = VS6_THEME_CONSTANTS.BG_FORM_DEFAULT;
  form.removedControlIds = [];
  const ctrls: VsFormControl[] = [
    {
      id: `${appId}-hdr`,
      name: 'lblHeader',
      kind: VsControlKind.Label,
      caption: `${form.title} (${form.subtitle})`,
      x: 18,
      y: 12,
      width: 260,
      height: 22,
      bgColor: VS6_THEME_CONSTANTS.BG_FORM_DEFAULT,
      fgColor: VS6_THEME_CONSTANTS.INK_ACCENT_BLUE,
      hrHandlerName: 'Form1_Load',
    },
  ];
  const btnRe = /<button\b[^>]*\bid="([^"]+)"[^>]*>([\s\S]*?)<\/button>/gi;
  let m: RegExpExecArray | null;
  let idx = 0;
  while ((m = btnRe.exec(sourceCode)) !== null) {
    const bid = m[1];
    const cap = m[2].replace(/<[^>]+>/g, '').trim() || bid;
    const cleanName = 'Command' + bid.replace(/[^a-zA-Z0-9]/g, '_');
    ctrls.push({
      id: bid,
      name: cleanName,
      kind: VsControlKind.CommandButton,
      caption: cap,
      x: 18 + (idx % 2) * 138,
      y: 48 + Math.floor(idx / 2) * 36,
      width: 126,
      height: 28,
      bgColor: VS6_THEME_CONSTANTS.BG_CONTROL_BUTTON,
      fgColor: VS6_THEME_CONSTANTS.INK_PRIMARY,
      hrHandlerName: `${cleanName}_Click`,
    });
    idx++;
  }
  form.controls = ctrls;
  form.selectedControlId = ctrls[0]?.id || 'Form1';
}

export function syncFormMetadataIntoHrSource(form: VsFormModel, sourceCode: string): string {
  if (!sourceCode.includes(`app ${form.appId}`)) return sourceCode;
  let updated = sourceCode;
  updated = updated.replace(/(\bwidth\s*:\s*)\d+/, `$1${Math.round(form.width)}`);
  updated = updated.replace(/(\bheight\s*:\s*)\d+/, `$1${Math.round(form.height)}`);
  if (form.title && form.title.trim()) {
    const safeTitle = form.title.replace(/["\\\r\n]/g, '').trim();
    updated = updated.replace(/(\bname\s*:\s*")([^"]*)(")/, `$1${safeTitle}$3`);
  }
  return updated;
}

export function syncFormControlsIntoHrSource(form: VsFormModel, sourceCode: string): string {
  if (!sourceCode.includes(`app ${form.appId}`)) return sourceCode;
  let updated = syncFormMetadataIntoHrSource(form, sourceCode);
  const hasInlineUi = /\b(?:ui|html|template)\s*:\s*`/.test(updated);
  if (!hasInlineUi) {
    return updated;
  }
  if (form.removedControlIds && form.removedControlIds.length > 0) {
    for (const remId of form.removedControlIds) {
      const escaped = remId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const tagRe = new RegExp(
        `\\s*<(?:button|div|span|input)[^>]*\\bid="${escaped}"[^>]*>(?:[\\s\\S]*?<\\/(?:button|div|span)>)?`,
        'gi'
      );
      updated = updated.replace(tagRe, '');
    }
  }
  for (const ctrl of form.controls) {
    const escapedId = ctrl.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const existingBtnRe = new RegExp(
      `(<(?:button|div|span|h2)\\b[^>]*\\bid="${escapedId}"[^>]*>)([^<]*)(<\\/(?:button|div|span|h2)>)`
    );
    if (existingBtnRe.test(updated)) {
      updated = updated.replace(existingBtnRe, (_all, openTag: string, _inner: string, closeTag: string) => {
        let nextOpen = openTag;
        if (/data-hr-pos="[^"]*"/.test(nextOpen)) {
          nextOpen = nextOpen.replace(/data-hr-pos="[^"]*"/, `data-hr-pos="${ctrl.x},${ctrl.y}"`);
        } else {
          nextOpen = nextOpen.replace(/>$/, ` data-hr-pos="${ctrl.x},${ctrl.y}">`);
        }
        nextOpen = nextOpen
          .replace(/(width\s*:\s*)\d+px/, `$1${ctrl.width}px`)
          .replace(/(height\s*:\s*)\d+px/, `$1${ctrl.height}px`)
          .replace(/(background(?:-color)?\s*:\s*)#[0-9a-fA-F]{3,8}/, `$1${ctrl.bgColor}`);
        return `${nextOpen}${ctrl.caption}${closeTag}`;
      });
    } else if (!updated.includes(`id="${ctrl.id}"`)) {
      const uiAnchorRe = /(<button\b[^>]*\bid="btn-notify"[^>]*>Alert Host<\/button>)/;
      const fallbackAnchor = '</div>\n    </div>\n  `,';
      let htmlSnippet = `<button class="action-btn" id="${ctrl.id}" data-hr-pos="${ctrl.x},${ctrl.y}" style="background-color:${ctrl.bgColor};color:${ctrl.fgColor};border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;font-size:10.5px;font-weight:bold;width:${ctrl.width}px;height:${ctrl.height}px;cursor:pointer;">${ctrl.caption}</button>`;
      if (ctrl.kind === VsControlKind.Label) {
        htmlSnippet = `<span id="${ctrl.id}" style="color:${ctrl.fgColor};font-size:11px;font-weight:bold;padding:4px 8px;">${ctrl.caption}</span>`;
      } else if (ctrl.kind === VsControlKind.TextBox) {
        htmlSnippet = `<input id="${ctrl.id}" value="${ctrl.caption}" style="background-color:#ffffff;color:#0f172a;border:1px solid #7f9db9;padding:2px 6px;font-size:11px;width:${ctrl.width}px;" />`;
      } else if (ctrl.kind === VsControlKind.CheckBox) {
        htmlSnippet = `<label id="${ctrl.id}-lbl" style="display:inline-flex;align-items:center;gap:6px;font-size:11px;color:${ctrl.fgColor};"><input type="checkbox" id="${ctrl.id}" checked /> ${ctrl.caption}</label>`;
      } else if (ctrl.kind === VsControlKind.OptionButton) {
        htmlSnippet = `<label id="${ctrl.id}-lbl" style="display:inline-flex;align-items:center;gap:6px;font-size:11px;color:${ctrl.fgColor};"><input type="radio" name="optGroup" id="${ctrl.id}" /> ${ctrl.caption}</label>`;
      } else if (ctrl.kind === VsControlKind.ComboBox) {
        htmlSnippet = `<select id="${ctrl.id}" style="background-color:#ffffff;color:#0f172a;border:1px solid #7f9db9;font-size:11px;padding:2px 4px;width:${ctrl.width}px;"><option selected>${ctrl.caption}</option><option>Item 1</option><option>Item 2</option></select>`;
      } else if (ctrl.kind === VsControlKind.ListBox) {
        htmlSnippet = `<select id="${ctrl.id}" size="3" style="background-color:#ffffff;color:#0f172a;border:1px solid #7f9db9;font-size:11px;padding:2px;width:${ctrl.width}px;"><option selected>${ctrl.caption}</option><option>Item 1</option><option>Item 2</option></select>`;
      } else if (ctrl.kind === VsControlKind.Frame) {
        htmlSnippet = `<fieldset id="${ctrl.id}" style="border:1px solid #aca899;padding:6px;width:${ctrl.width}px;height:${ctrl.height}px;"><legend style="font-size:10px;color:#003c74;font-weight:bold;padding:0 4px;">${ctrl.caption}</legend></fieldset>`;
      } else if (ctrl.kind === VsControlKind.PictureBox) {
        htmlSnippet = `<div id="${ctrl.id}" style="border:1px solid #7f9db9;background-color:#ffffff;width:${ctrl.width}px;height:${ctrl.height}px;display:flex;align-items:center;justify-content:center;color:#475569;font-size:10px;">${ctrl.caption}</div>`;
      } else if (ctrl.kind === VsControlKind.Timer) {
        htmlSnippet = `<div id="${ctrl.id}" style="display:none;" data-interval="1000">⏱ ${ctrl.caption}</div>`;
      } else if (ctrl.kind === VsControlKind.CounterDisplay) {
        htmlSnippet = `<span id="${ctrl.id}" style="background-color:#ffffff;border:1px solid #7f9db9;padding:2px 8px;font-family:monospace;font-size:18px;color:#0054e3;font-weight:bold;">${ctrl.caption}</span>`;
      } else if (ctrl.kind === VsControlKind.ProgressBar) {
        htmlSnippet = `<div id="${ctrl.id}" style="background-color:#ffffff;border:1px solid #7f9db9;height:18px;width:${ctrl.width}px;overflow:hidden;"><div style="background-color:#0054e3;width:75%;height:100%;"></div></div>`;
      }
      if (uiAnchorRe.test(updated)) {
        updated = updated.replace(uiAnchorRe, `$1\n        ${htmlSnippet}`);
      } else if (updated.includes(fallbackAnchor)) {
        updated = updated.replace(fallbackAnchor, `  ${htmlSnippet}\n      ${fallbackAnchor}`);
      } else {
        const genericUiRe = /(\b(?:ui|html|template)\s*:\s*`[\s\S]*?)(\n\s*<\/div>\s*\n\s*`)/;
        const rawUiCloseRe = /(\b(?:ui|html|template)\s*:\s*`[\s\S]*?)(`)/;
        if (genericUiRe.test(updated)) {
          updated = updated.replace(genericUiRe, `$1\n      ${htmlSnippet}$2`);
        } else if (rawUiCloseRe.test(updated)) {
          updated = updated.replace(rawUiCloseRe, `$1\n      ${htmlSnippet}\n  $2`);
        }
      }
      const isInteractive =
        ctrl.kind === VsControlKind.CommandButton ||
        ctrl.kind === VsControlKind.CheckBox ||
        ctrl.kind === VsControlKind.OptionButton ||
        ctrl.kind === VsControlKind.ComboBox ||
        ctrl.kind === VsControlKind.ListBox ||
        ctrl.kind === VsControlKind.Timer ||
        ctrl.kind === VsControlKind.PictureBox ||
        ctrl.kind === VsControlKind.TextBox;
      if (isInteractive && !updated.includes(`getElementById('${ctrl.id}')`)) {
        const delta = typeof ctrl.deltaValue === 'number' ? ctrl.deltaValue : 1;
        const autoForwardJs =
          `document.getElementById('${ctrl.id}')?.addEventListener('click', () => {\n` +
          `      const dbg = window.HR_DEBUG_ENGINE;\n` +
          `      const outEl = typeof out !== 'undefined' ? out : document.getElementById('hr-app-output');\n` +
          `      if (dbg) {\n` +
          `        dbg.interceptOrExecuteEvent('app-${form.appId}', '${ctrl.hrHandlerName}', '${ctrl.id}', typeof count === 'number' ? count : 0, ${delta}, window.__vs6_active_source || '', (newVal, msg) => {\n` +
          `          if (typeof count === 'number') count = newVal;\n` +
          `          if (typeof updateDisplay === 'function') updateDisplay();\n` +
          `          if (outEl) outEl.innerHTML = '<span style="color:#0369a1;font-weight:bold;">[HR SERVER]</span> ' + msg;\n` +
          `        });\n` +
          `      } else if (window.hrOs && window.hrOs.ipc && typeof window.hrOs.ipc.invokeHr === 'function') {\n` +
          `        const argVal = typeof count === 'number' ? count : 0;\n` +
          `        window.hrOs.ipc.invokeHr('${ctrl.hrHandlerName}', [argVal]).then(res => {\n` +
          `          if (outEl) outEl.textContent = '[HR WASM] ${ctrl.hrHandlerName}() -> ' + String(res);\n` +
          `        }).catch(err => {\n` +
          `          if (outEl) outEl.textContent = '[HR WASM ERR] ' + String(err);\n` +
          `        });\n` +
          `      }\n` +
          `    });\n\n    `;
        const scriptAnchor = "document.getElementById('btn-notify')?.addEventListener('click'";
        if (updated.includes(scriptAnchor)) {
          updated = updated.replace(scriptAnchor, `${autoForwardJs}${scriptAnchor}`);
        } else {
          const existingScriptRe = /(\b(?:script|ts|js|client_script)\s*:\s*`[\s\S]*?)(`)/;
          if (existingScriptRe.test(updated)) {
            updated = updated.replace(existingScriptRe, `$1\n    ${autoForwardJs}$2`);
          } else {
            const appBlockCloseRe = /(\bapp\s+[a-zA-Z0-9_-]+\s*\{[\s\S]*?`\s*)(\n\})/;
            if (appBlockCloseRe.test(updated)) {
              updated = updated.replace(appBlockCloseRe, `$1,\n\n  script: \`\n    ${autoForwardJs}\`$2`);
            }
          }
        }
      }
    }
    const isInteractive =
      ctrl.kind === VsControlKind.CommandButton ||
      ctrl.kind === VsControlKind.CheckBox ||
      ctrl.kind === VsControlKind.OptionButton ||
      ctrl.kind === VsControlKind.ComboBox ||
      ctrl.kind === VsControlKind.ListBox ||
      ctrl.kind === VsControlKind.Timer ||
      ctrl.kind === VsControlKind.PictureBox ||
      ctrl.kind === VsControlKind.TextBox;
    if (isInteractive) {
      const res = ensureCodeBehindHandler(form, ctrl, updated);
      updated = res.updatedSource;
    }
  }
  return updated;
}
