/**
 * HR-OS Application Registry
 * ==========================
 * Centralized directory of all system applications.
 */

import { AppDefinition } from '../core/types';
import { VFS_INSTANCE } from '../core/vfs';
import { BrowserApp } from './browser';
import { ExplorerApp } from './explorer';
import { TerminalApp } from './terminal';
import { EditorApp } from './editor';
import { CalculatorApp } from './calculator';
import { TaskMgrApp } from './taskmgr';
import { DiagnosticsApp } from './diagnostics';
import { WasmRunnerApp } from './wasm_runner';
import { WeatherApp } from './weather';
import { DisplayPropsApp } from './display_props';
import { HelpApp } from './help';
import { RdpApp } from './rdp';
import { MinesweeperApp } from './minesweeper';
import { PaintApp } from './paint';
import { RunApp } from './run_dialog';
import { TurnOffApp } from './turn_off';
import { DateTimePropsApp } from './datetime_props';
import { VolumePopupApp } from './volume_popup';
import { NetworkStatusApp } from './network_status';
import { ProgramsManagerApp } from './programs_manager';
import { DoomApp } from './doom';

export const APPS: AppDefinition[] = [
  BrowserApp,
  ExplorerApp,
  TerminalApp,
  EditorApp,
  CalculatorApp,
  TaskMgrApp,
  DiagnosticsApp,
  WasmRunnerApp,
  WeatherApp,
  DisplayPropsApp,
  HelpApp,
  RdpApp,
  MinesweeperApp,
  PaintApp,
  RunApp,
  TurnOffApp,
  DateTimePropsApp,
  VolumePopupApp,
  NetworkStatusApp,
  ProgramsManagerApp,
  DoomApp,
];

export function getAppById(id: string, apps: AppDefinition[] = APPS): AppDefinition | undefined {
  const normalized = id.toLowerCase();
  const withPrefix = normalized.startsWith('app-') ? normalized : `app-${normalized}`;
  return apps.find(a => a.id.toLowerCase() === normalized || a.id.toLowerCase() === withPrefix);
}

export function resolveAppForExtension(extOrFilename: string, apps: AppDefinition[] = APPS): AppDefinition | undefined {
  const cleanExt = (extOrFilename.includes('.') ? extOrFilename.split('.').pop() || '' : extOrFilename).toLowerCase();
  if (!cleanExt) return undefined;
  return apps.find(a => a.fileExtensions && a.fileExtensions.includes(cleanExt));
}

export function syncAppBinariesToVfs(apps: AppDefinition[] = APPS): void {
  const root = VFS_INSTANCE.getRoot();
  const binDir = root.children['bin'];
  if (!binDir || binDir.type !== 'dir') return;
  for (const app of apps) {
    if (!app.binaryPath || !app.binaryPath.startsWith('/bin/')) continue;
    const binName = app.binaryPath.slice('/bin/'.length);
    if (!binName || binDir.children[binName]) continue;
    const ext = binName.includes('.') ? binName.split('.').pop() : 'elf';
    binDir.children[binName] = {
      name: binName,
      type: 'file',
      size: ((app.defaultWidth || 400) * (app.defaultHeight || 300)) / 2,
      extension: ext,
      dateModified: '2026-08-27 00:52',
      attributes: '-rwxr-xr-x',
      appId: app.id,
      appName: app.name,
      appSubtitle: app.subtitle,
      appCategory: app.category,
      content: `[ELF 64-bit LSB executable, x86-64, ${app.name} (${app.subtitle})]`,
    };
  }
}

export function registerApp(appDef: AppDefinition): AppDefinition {
  const existingIdx = APPS.findIndex(a => a.id === appDef.id);
  if (existingIdx !== -1) {
    APPS[existingIdx] = appDef;
  } else {
    APPS.push(appDef);
  }
  syncAppBinariesToVfs(APPS);
  if (typeof window !== 'undefined') {
    window.APPS = APPS;
  }
  return appDef;
}

syncAppBinariesToVfs(APPS);

if (typeof window !== 'undefined') {
  window.APPS = APPS;
  window.registerApp = registerApp;
  window.getAppById = getAppById;
}
