/**
 * HR-OS Desktop Shell — Core Type Definitions
 * ===========================================
 * Strongly-typed definitions for WindowManager, Applications, and VFS.
 */

export interface WindowGeometry {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface WindowState {
  id: string;
  appId?: string;
  pid?: number;
  binaryPath?: string;
  title: string;
  iconSvg: string;
  iconBg?: string;
  x: number;
  y: number;
  width: number;
  height: number;
  prevX?: number;
  prevY?: number;
  prevW?: number;
  prevH?: number;
  isMaximized: boolean;
  isMinimized: boolean;
  isUnlaunched?: boolean;
  isSnapped?: boolean;
  maximizable?: boolean;
  zIndex: number;
  element: HTMLElement;
  taskbarButton?: HTMLElement;
  contentRendered?: boolean;
  onClose?: (win: WindowState) => void;
}

export interface WindowConfig {
  id: string;
  appId?: string;
  pid?: number;
  binaryPath?: string;
  title: string;
  iconSvg: string;
  iconBg?: string;
  width: number;
  height: number;
  x?: number;
  y?: number;
  maximizable?: boolean;
  customHeaderHtml?: string;
  contentRenderer: (bodyEl: HTMLElement, winState: WindowState) => void;
  onClose?: (win: WindowState) => void;
}

export enum AppId {
  Browser = 'app-browser',
  Explorer = 'app-explorer',
  Terminal = 'app-terminal',
  Editor = 'app-editor',
  Calculator = 'app-calculator',
  TaskMgr = 'app-taskmgr',
  Diagnostics = 'app-diagnostics',
  WasmRunner = 'app-wasm',
  Weather = 'app-weather',
  DisplayProps = 'app-display-props',
  Help = 'app-help',
  Rdp = 'app-rdp',
  Minesweeper = 'app-minesweeper',
  Paint = 'app-paint',
  Run = 'app-run',
  TurnOff = 'app-turnoff',
  DateTime = 'app-datetime',
  Volume = 'app-volume',
  NetworkStatus = 'app-network',
  Programs = 'app-programs',
  Doom = 'app-doom',
}

export enum ShellEvent {
  LaunchApp = 'hr:launch-app',
  ThemeChange = 'hr:theme-change',
  BrowserNavigate = 'hr:browser-navigate',
  AppsChanged = 'hr:apps-changed',
}

export enum WasiErrno {
  ESUCCESS = 0,
  E2BIG = 1,
  EACCES = 2,
  EBADF = 8,
  EFAULT = 21,
  EFBIG = 22,
  EINVAL = 28,
  ENOENT = 44,
  ESPIPE = 70,
  ENOTCAPABLE = 76,
}

export enum WasiFd {
  STDIN = 0,
  STDOUT = 1,
  STDERR = 2,
  PREOPEN_ROOT = 3,
}

export const BROWSER_URLS = {
  DEFAULT_HOME: 'about:home',
  MEDIA_HUB: 'about:media',
  EXAMPLE_ORG: 'https://example.org',
  TOOLS_PORTAL: 'http://10.0.2.2:18080/tools.html',
  TEST_DASHBOARD: 'http://10.0.2.2:18080/test_dashboard.html',
  ACID2: 'http://10.0.2.2:18080/acid2.html',
  ASYNC_FETCH: 'http://10.0.2.2:18080/test_async_fetch.html',
  EXFAT_TOOLS: 'file:///mnt/exfat/tools.html',
  EXFAT_DASHBOARD: 'file:///mnt/exfat/test_dashboard.html',
  EXFAT_ACID2: 'file:///mnt/exfat/acid2.html',
  GATEWAY_BASE: 'http://10.0.2.2:18080/',
} as const;

export const HR_RPC_TYPES = {
  APP_ACTION: 'hr:app-action',
  VFS_READ: 'hr:vfs-read',
  VFS_WRITE: 'hr:vfs-write',
  VFS_DELETE: 'hr:vfs-delete',
  VFS_LIST: 'hr:vfs-list',
  AUDIO_PLAY_TONE: 'hr:audio-play-tone',
  API_REQUEST: 'hr:api-request',
  INVOKE_HR: 'hr:invoke-hr',
  UI_NOTIFY: 'hr:ui-notify',
  UI_SET_TITLE: 'hr:ui-set-title',
  UI_CLOSE: 'hr:ui-close',
  SYS_STATS: 'hr:sys-stats',
  RPC_RESPONSE: 'hr:rpc-response',
  UI_MIRROR_TEXT: 'hr:ui-mirror-text',
  WASM_UI_SET_TEXT: 'hr:wasm-ui-set-text',
  DOM_EVENT: 'hr:dom-event',
  APPS_LIST: 'hr:apps-list',
  APPS_LAUNCH: 'hr:apps-launch',
  BUS_SUBSCRIBE: 'hr:bus-subscribe',
  BUS_UNSUBSCRIBE: 'hr:bus-unsubscribe',
  BUS_PUBLISH: 'hr:bus-publish',
  BUS_EVENT: 'hr:bus-event',
  BUS_REQUEST: 'hr:bus-request',
  BUS_REPLY: 'hr:bus-reply',
  CLIPBOARD_READ: 'hr:clipboard-read',
  CLIPBOARD_WRITE: 'hr:clipboard-write',
  SHARED_LIST: 'hr:shared-list',
  SHARED_READ: 'hr:shared-read',
  SHARED_WRITE: 'hr:shared-write',
} as const;

export interface WindowManagerInterface {
  openWindow(config: WindowConfig): WindowState;
  focusWindow(id: string): void;
  minimizeWindow(id: string): void;
  toggleMaximize(id: string): void;
  closeWindow(id: string): void;
  unsnapWindow?(id: string): void;
  restoreMinimizedWindow?(id: string): void;
  toggleShowDesktop?(): void;
  cascadeWindows?(): void;
  tileWindows?(mode: 'horizontal' | 'vertical'): void;
  openWindowSystemMenu?(id: string, anchorX?: number, anchorY?: number): void;
  getAltTabOrderedWindows?(): WindowState[];
  refreshThemeSurfaces?(): void;
  getMruHistory?(): string[];
  getOpenWindows(): WindowState[];
  getWindow(id: string): WindowState | undefined;
  getActiveWindow(): WindowState | null;
  setupWindowDragging(headerEl: HTMLElement, winState: WindowState): void;
  setupWindowResizing(winState: WindowState): void;
  adoptExistingWindows(): void;
  setupKeyboardShortcuts(): void;
  computeDamageRect(x1: number, y1: number, w1: number, h1: number, x2: number, y2: number, w2: number, h2: number): WindowGeometry;
  notify(message: string, level?: 'info' | 'success' | 'warning' | 'error', appName?: string, durationMs?: number): void;
  showModal(title: string, bodyContent: HTMLElement | string, options?: { width?: number; buttons?: Array<{ label: string; primary?: boolean; onClick: (close: () => void, modalEl: HTMLElement) => void }> }): { close: () => void; modalElement: HTMLElement };
}

export type AppIdentifier = AppId | `app-${string}`;

export enum StartMenuSlot {
  PinnedLeft = 'pinned-left',
  FrequentLeft = 'frequent-left',
  SystemRight = 'system-right',
  TrayApplet = 'tray-applet',
  FooterPower = 'footer-power',
}

export interface AppDefinition {
  id: AppIdentifier;
  name: string;
  subtitle: string;
  category: string;
  binaryPath?: string;
  iconSvg: string;
  windowIconSvg?: string;
  iconBg: string;
  iconGlow?: string;
  defaultWidth?: number;
  defaultHeight?: number;
  startMenuSlot?: StartMenuSlot;
  startMenuLabel?: string;
  startMenuSublabel?: string;
  startMenuBold?: boolean;
  desktopShortcut?: boolean;
  desktopShortcutLabel?: string;
  desktopIconBadgeHtml?: string;
  cliAliases?: readonly string[];
  fileExtensions?: readonly string[];
  hotkeys?: readonly string[];
  ctrlAltShortcut?: string;
  dismissOnEscape?: boolean;
  trayBadgeHtml?: string;
  renderStaticHtml?: () => string;
  bindControls?: (winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) => void;
  launch: (wm: WindowManagerInterface, args?: string[]) => void;
}


export interface VfsFile {
  name: string;
  type: 'file';
  size: number;
  content: string;
  extension?: string;
  dateModified?: string;
  attributes?: string;
  isAppContainer?: boolean;
  appId?: string;
  appName?: string;
  appSubtitle?: string;
  appCategory?: string;
  appIconSvg?: string;
  appIconBg?: string;
}

export interface VfsDirectory {
  name: string;
  type: 'dir';
  size: number;
  dateModified?: string;
  attributes?: string;
  children: Record<string, VfsNode>;
}

export type VfsNode = VfsFile | VfsDirectory;

export type ThemeName = 'cobalt-blue' | 'cobalt-silver' | 'cobalt-olive' | 'modern-dark' | 'classic-bevel';

export type ThemeChromeId =
  | ThemeName
  | 'cobalt-sky'
  | 'classic-slate'
  | 'high-contrast';

export function isThemeName(val: string): val is ThemeName {
  return (
    val === 'cobalt-blue' ||
    val === 'cobalt-silver' ||
    val === 'cobalt-olive' ||
    val === 'modern-dark' ||
    val === 'classic-bevel'
  );
}

export function isThemeChromeId(val: string): val is ThemeChromeId {
  return (
    isThemeName(val) ||
    val === 'cobalt-sky' ||
    val === 'classic-slate' ||
    val === 'high-contrast'
  );
}

export function normalizeThemeChromeId(raw: string): ThemeChromeId | null {
  const cleaned = raw.trim().toLowerCase();
  if (isThemeChromeId(cleaned)) {
    return cleaned;
  }
  if (cleaned === 'cobalt' || cleaned === 'royal-blue') return 'cobalt-sky';
  if (cleaned === 'dark') return 'modern-dark';
  if (cleaned === 'classic') return 'classic-bevel';
  return null;
}

export function normalizeThemeName(raw: string): ThemeName | null {
  const chromeId = normalizeThemeChromeId(raw);
  if (!chromeId) return null;
  if (isThemeName(chromeId)) return chromeId;
  if (chromeId === 'cobalt-sky') return 'cobalt-blue';
  if (chromeId === 'classic-slate') return 'classic-bevel';
  if (chromeId === 'high-contrast') return 'modern-dark';
  return null;
}

export type CalcViewMode = 'standard' | 'scientific';

export interface ExfatCacheStats {
  slotsTotal: number;
  slotsValid: number;
  dirtyCount: number;
  readHits: number;
  readMisses: number;
  writeHits: number;
  evictions: number;
  syncCount: number;
  prefetchHits: number;
  coalescedWrites: number;
  hitRatio: number;
  avgLatencyUs: number;
}

export type HrProcessState = 'RUNNING' | 'READY' | 'BLOCKED' | 'SLEEPING' | 'TRACED' | 'TRACED (BKPT)' | 'DONE';

export interface HrProcessInfo {
  pid: number;
  name: string;
  appId?: string;
  windowId?: string;
  binaryPath?: string;
  state: HrProcessState;
  cpuPercent: number;
  memoryMb: number;
  threads: number;
  priority: number;
}

export interface HrSystemStats {
  cpuUsage: number;
  memoryUsedMb: number;
  memoryTotalMb: number;
  memoryFreeMb: number;
  uptimeSeconds: number;
  interruptCount: number;
  threadCount: number;
  processCount: number;
  bcacheHits: number;
  bcacheMisses: number;
  dirtySectors: number;
}

export interface HrSystemInfo {
  osName: string;
  osVersion: string;
  osEdition: string;
  buildNumber: string;
  arch: string;
  cpuModel: string;
  cpuVendor: string;
  cpuCores: number;
  cpuFeatures: string[];
  pageSize: number;
  vramBase: string;
  vramSizeMb: number;
  activeResolution: string;
  colorDepth: string;
  graphicsSubsystem: string;
  uiSubsystem: string;
  linearBlitter: string;
  vblankPort: string;
  storageSubsystem: string;
  registeredUser: string;
  computerName: string;
}

export interface HrNetworkInterface {
  name: string;
  adapterModel: string;
  ipAddress: string;
  netmask: string;
  gateway: string;
  dnsServer: string;
  macAddress: string;
  linkStatus: string;
  packetsReceived: number;
  packetsSent: number;
  bytesReceived: number;
  bytesSent: number;
}

export interface WasiExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export interface KernelTelemetrySnapshot {
  arena_used_bytes: number;
  arena_total_bytes: number;
  tz_offset_min?: number;
  alloc_calls: number;
  ticks: number;
  cpu_usage?: number;
  cpu_model?: string;
  cpu_vendor?: string;
  cpu_cores?: number;
  cpu_features?: string[];
  arch?: string;
  os_name?: string;
  os_version?: string;
  os_edition?: string;
  hostname?: string;
  username?: string;
  page_size?: number;
  fb_width?: number;
  fb_height?: number;
  fb_bpp?: number;
  net_name?: string;
  net_model?: string;
  net_ip?: string;
  net_netmask?: string;
  net_gateway?: string;
  net_mac?: string;
  net_dns?: string;
  net_status?: string;
  net_rx_bytes?: number;
  net_rx_packets?: number;
  net_tx_bytes?: number;
  net_tx_packets?: number;
  pipe_read_slot?: number;
  pipe_read_len?: number;
  pipe_read_hex?: string;
  audio_frames_written?: number;
  processes?: HrProcessInfo[];
}

export interface KernelPipeSlot {
  state: number;
  readHead: number;
  writeTail: number;
  count: number;
  readers: number;
  writers: number;
  buffer: Uint8Array;
  onReadable: Set<() => void>;
}

export interface KernelFdEntry {
  type: number;
  pipeSlot: number;
  flags: number;
}

export interface HrHostFsBridge {
  readdir(path: string): Promise<string[]>;
  listDirectory(path: string): VfsNode[];
  readFile(path: string, binary?: false): string | null;
  readFile(path: string, binary: true): Uint8Array | null;
  readFile(path: string, binary?: boolean): string | Uint8Array | null;
  writeFile(path: string, data: string | Uint8Array): boolean;
  deleteFile(path: string): boolean;
  exists(path: string): boolean;
  sync(): void;
  getStats(): ExfatCacheStats;
}

export interface HrHostSysBridge {
  ready(): Promise<KernelTelemetrySnapshot | null>;
  refreshTelemetry(): Promise<KernelTelemetrySnapshot | null>;
  onTelemetryUpdate(listener: (snapshot: KernelTelemetrySnapshot) => void): () => void;
  getProcesses(): HrProcessInfo[];
  spawnProcess(appId: string, name: string, binaryPath?: string, memoryMb?: number, priority?: number): HrProcessInfo;
  setProcessState(appIdOrPid: string | number, state: 'RUNNING' | 'READY' | 'SLEEPING' | 'TRACED' | 'TRACED (BKPT)', memoryMb?: number): void;
  terminateAppProcess(appId: string): boolean;
  getStats(): HrSystemStats;
  getSystemInfo(): HrSystemInfo;
  killProcess(pid: number): boolean;
  pipe(): [number, number];
  registerPipeConsumer(fd: number, onReadable: () => void): () => void;
  isPipeEof(fd: number): boolean;
  pipeWrite(fd: number, data: Uint8Array | string): number;
  pipeRead(fd: number, maxBytes?: number): Uint8Array;
  dup2(oldfd: number, newfd: number): number;
  isFdPipe(fd: number): boolean;
  closeFd(fd: number): number;
  playKernelTone(freqHz: number, durationMs: number, volume?: number): number;
}

export interface HrApiResponse<T = unknown> {
  status: number;
  ok: boolean;
  data: T;
  error?: string;
}

export type HrAppBackendKind = 'hr-wasm' | 'wasi-p1' | 'native-elf';

export interface HrAppBackendSpec {
  kind: HrAppBackendKind;
  entry?: string;
  nativeBinary?: string;
  nativeApiPrefix?: string;
  wasmFallback?: 'hr-wasm' | 'wasi-p1';
  routes?: Record<string, string>;
}

export interface HrHostSdkInterface {
  ready(): Promise<KernelTelemetrySnapshot | null>;
  refreshTelemetry(): Promise<KernelTelemetrySnapshot | null>;
  onTelemetryUpdate(listener: (snapshot: KernelTelemetrySnapshot) => void): () => void;
  readonly fs: HrHostFsBridge;
  readonly sys: HrHostSysBridge;
  readonly wasi: {
    executeWasi(bytecode: Uint8Array, args?: string[], env?: Record<string, string>): Promise<WasiExecResult>;
  };
  readonly net: {
    fetch(url: string, options?: RequestInit): Promise<Response>;
    getInterfaceInfo(): HrNetworkInterface;
  };
  readonly compiler: {
    compile(source: string): unknown;
  };
  readonly ui: {
    notify(title: string, message: string, type?: 'info' | 'success' | 'warn' | 'error'): void;
  };
  readonly api: {
    request<T = unknown>(method: 'GET' | 'POST', path: string, payload?: unknown): Promise<HrApiResponse<T>>;
    get<T = unknown>(path: string): Promise<HrApiResponse<T>>;
    post<T = unknown>(path: string, payload?: unknown): Promise<HrApiResponse<T>>;
  };
}

export interface ThemeManagerInterface {
  init(): void;
  getTheme(): ThemeName;
  getActiveChromeId?(): ThemeChromeId;
  setTheme(themeName: ThemeName | ThemeChromeId | string): void;
}

export interface VfsServiceInterface {
  listDirectory(path: string): VfsNode[];
  readFile(path: string): string | null;
  writeFile(path: string, content: string, metadata?: Partial<VfsFile>): void;
  removeNode(path: string): boolean;
  resolvePath(path: string): VfsNode | null;
}

export interface ExfatServiceInterface {
  mountVolume(): void;
  readFile(path: string): string | null;
  writeFile(path: string, content: string): { success: boolean; bytesWritten: number; message: string } | boolean;
  deleteFile(path: string): boolean;
  sync(): void;
  getStats(): ExfatCacheStats;
}

export interface CustomAppLaunchEvent extends Event {
  detail?: {
    appId?: string;
    args?: string[];
  };
}

export interface HrDebugEngineInterface {
  setBreakpoint(line: number, enabled: boolean): void;
  interceptOrExecuteEvent(
    appId: string,
    handlerName: string,
    controlId: string,
    currentVal: number,
    delta: number,
    sourceCode: string,
    onCommit: (val: number) => void
  ): boolean;
  stepNext(): unknown;
  stepInto?(sourceCode?: string): unknown;
  getLocals(): Array<{ name: string; value: string }>;
  continueExecution(): { finished: boolean };
}

export interface HrCompilerDiagnostic {
  stage: string;
  line: number;
  col: number;
  len: number;
  message: string;
}

declare global {
  interface Window {
  hrOs?: HrHostSdkInterface;
  HR_SDK?: HrHostSdkInterface;
  __HROS_INITIAL_TELEMETRY?: KernelTelemetrySnapshot;
  __hros_kernel_pipe_read_hex?: (slot: number, maxBytes: number) => string;
  __hros_wm?: WindowManagerInterface;
  wm?: WindowManagerInterface;
  WINDOW_MANAGER?: WindowManagerInterface;
  __hros_theme?: ThemeManagerInterface;
  setTheme?: (name: ThemeName | ThemeChromeId | string) => void;
  getTheme?: () => ThemeName;
  __BG_PNG_MAP?: Record<string, string>;
  __bgPng?: (hex: string) => string;
  __hros_vfs?: VfsServiceInterface;
  __hros_exfat?: ExfatServiceInterface;
  __hros_clipboard?: string;
  __hros_clipboard_get?: () => string;
  __hros_clipboard_set?: (text: string) => void;
  ClipboardManager?: unknown;
  __vs6_active_source?: string;
  APPS?: AppDefinition[];
  registerApp?: (app: AppDefinition) => void;
  getAppById?: (id: string) => AppDefinition | undefined;
  __hros_switch_app?: (appId: string) => void;
  __hros_browser_navigate?: (url: string) => void;
  __hros_browser_reload?: () => void;
  __hros_browser_forward?: () => void;
  __hros_native_webview_host?: boolean;
  __hros_drain_browser_cmds?: () => string;
  __hros_on_native_browser_state?: (state: {
    tabId: string;
    url: string;
    title: string;
    loading: boolean;
    canBack: boolean;
    canForward: boolean;
    cookies: number;
    error: string;
  }) => void;
  __hros_on_native_browser_focus?: () => void;
  __hros_on_native_browser_evicted?: (tabId: string) => void;
  __hros_drain_queue?: () => string;
  __hros_jsonp_seq?: number;
  __hros_jsonp_dispatch?: Record<string, (res: { status: number; body: string }) => void>;
  [key: `__hros_j_${number}`]: ((res: { status: number; body: string }) => void) | undefined;
  __hros_tz_offset?: number;
  webkitAudioContext?: typeof AudioContext;
  HR_DEBUG_ENGINE?: HrDebugEngineInterface;
  HR_WASM_BACKEND?: unknown;
  HR_OS_BROWSER_TESTER?: unknown;
  USB_SERVICE?: unknown;
  WASM_MODULES?: Record<string, unknown>;
  HrAppInstaller?: unknown;
  HrCompiler?: unknown;
  HR_RPC_TYPES?: typeof HR_RPC_TYPES;
  VFS_INSTANCE?: VfsServiceInterface;
  EXFAT_SERVICE?: ExfatServiceInterface;
  WindowManager?: unknown;
  bgrSolidPngDataUri?: (hexColor: string) => string;
  applySolidSurface?: (el: HTMLElement, hexColor: string) => void;
  solidifyCssText?: (css: string) => string;
  solidifyHtmlString?: (html: string) => string;
  solidifyDomSurfaces?: (root?: ParentNode) => void;
  renderStartMenuHtml?: (apps?: AppDefinition[]) => string;
  renderDesktopShortcutsHtml?: (apps?: AppDefinition[]) => string;
  showXpBalloon?: (title?: string, message?: string) => void;
  hideXpBalloon?: () => void;
  renderCalculatorHtml?: (mode?: CalcViewMode) => string;
  bindCalculatorControls?: (body: HTMLElement, initialMode?: CalcViewMode) => void;
  renderEditorHtml?: (initCode?: string) => string;
  bindEditorControls?: (body: HTMLElement, wmArg?: WindowManagerInterface, initialPath?: string) => void;
  renderExplorerHtml?: () => string;
  bindExplorerControls?: (body: HTMLElement, wm: WindowManagerInterface, initialPath?: string) => void;
  renderRunDialogHtml?: () => string;
  bindRunControls?: (body: HTMLElement, wm: WindowManagerInterface) => void;
  renderTerminalHtml?: () => string;
  bindTerminalControls?: (body: HTMLElement, wmArg?: WindowManagerInterface) => void;
  __hros_sanitize_browser_html?: (rawHtml: string, baseUrl?: string) => string;
  __hros_sanitize_css_block?: (rawCss: string, baseUrl?: string, scopeRoot?: string) => string;
  __HROS_LIVE_GATEWAY__?: boolean;
  hasLiveKernelGateway?: () => boolean;
  markKernelGatewayUnavailable?: () => void;
  }
}

export type ExplorerNode = VfsNode & {
  content?: string;
  extension?: string;
  isAppContainer?: boolean;
  appId?: string;
  appName?: string;
  appSubtitle?: string;
  appCategory?: string;
  appIconSvg?: string;
  appIconBg?: string;
};

export interface RustFrontendWasmExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  hr_wasm_alloc: (len: number) => number;
  hr_wasm_free: () => void;
  hr_wasm_compile_source: (ptr: number, len: number) => number;
  hr_wasm_format_source: (ptr: number, len: number) => number;
  hr_wasm_get_report_ptr: () => number;
  hr_wasm_get_report_len: () => number;
  hr_wasm_get_output_ptr: () => number;
  hr_wasm_get_output_len: () => number;
}

export interface NodeBufferLike extends ArrayLike<number> {
  toString(encoding?: string): string;
}

export interface NodeBufferStatic {
  from(input: string | Uint8Array, encoding?: string): NodeBufferLike;
}

export interface NodeFsSubset {
  existsSync(path: string): boolean;
  readFileSync(path: string): Uint8Array;
}

export interface NodeProcessSubset {
  readonly env?: Record<string, string | undefined>;
}

export interface HostGlobalEnvironment {
  exports?: Record<string, unknown>;
  Buffer?: NodeBufferStatic;
  process?: NodeProcessSubset;
  require?: (mod: string) => NodeFsSubset;
}

export function getHostGlobals(): HostGlobalEnvironment {
  return globalThis as unknown as HostGlobalEnvironment;
}

export function exportCommonJsSymbols(symbols: Record<string, unknown>): void {
  const g = getHostGlobals();
  if (typeof g.exports !== 'undefined' && g.exports !== null) {
    for (const [k, v] of Object.entries(symbols)) {
      g.exports[k] = v;
    }
  }
}

export function hasInlineStyle(el: unknown): el is HTMLElement {
  return (
    typeof el === 'object' &&
    el !== null &&
    'style' in el &&
    typeof (el as { style?: unknown }).style === 'object' &&
    (el as { style?: unknown }).style !== null
  );
}

export function isParentDomNode(node: unknown): node is ParentNode {
  return (
    typeof node === 'object' &&
    node !== null &&
    'querySelectorAll' in node &&
    typeof (node as { querySelectorAll?: unknown }).querySelectorAll === 'function'
  );
}

export function formatUnknownError(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  if (typeof err === 'object' && err !== null && 'message' in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === 'string' && msg.length > 0) {
      return msg;
    }
  }
  return String(err);
}

export function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export const BOUND_DOM_ELEMENTS = new WeakSet<EventTarget>();
export const CALC_KEYDOWN_HANDLERS = new WeakMap<HTMLElement, (e: KeyboardEvent) => void>();
export const WINDOW_FOCUS_HOOKS = new WeakMap<Element, () => void>();
export const WINDOW_CLOSE_HOOKS = new WeakMap<Element, () => void>();
export const WINDOW_STATE_BY_EL = new WeakMap<Element, WindowState>();
export const SELECT_LAST_NAMES_CACHE = new WeakMap<Element, string>();
export const EXPLORER_DELETE_HOOKS = new WeakMap<Element, () => void>();
export const EDITOR_OPEN_FILE_HOOKS = new WeakMap<Element, (path: string, content: string) => void>();
export const PAINT_OPEN_FILE_HOOKS = new WeakMap<Element, (path: string) => void>();
