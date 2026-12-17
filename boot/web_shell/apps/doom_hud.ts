/**
 * DOM — Metallic Logo, Campaign Story Catalog, Facility Map, Marine HUD & Automap
 */

import { isStandardRgbBrowser } from '../core/surface';
import { escapeHtml, getHostGlobals } from '../core/types';

export const DOOM_FB_WIDTH = 320;
export const DOOM_FB_HEIGHT = 192;
export const DOOM_MAP_SIZE = 16;
export const DOOM_MAX_ENEMIES = 16;
export const DOOM_MAX_ITEMS = 16;
export const DOOM_MAX_PROJ = 12;
export const DOOM_FACE_WIDTH = 42;
export const DOOM_FACE_HEIGHT = 34;

export const MEM_MAP_BASE = 6144;
export const MEM_DOOR_BASE = 7168;
export const MEM_STATE_BASE = 8192;
export const MEM_ENEMIES_BASE = 9216;
export const MEM_ITEMS_BASE = 10240;
export const MEM_PROJ_BASE = 11264;
export const MEM_SEEN_BASE = 13312;
export const MEM_FB_BASE = 327680;

const MINIMAP_CELL_PX = 7;
const MINIMAP_HASH_MUL = 31;
const MINIMAP_HASH_X_MUL = 73;
const MINIMAP_HASH_Y_MUL = 193;
const MINIMAP_HASH_ST_MUL = 17;

export enum DoomStateOffset {
  Px = 0,
  Py = 4,
  Angle = 8,
  Hp = 12,
  Armor = 16,
  AmmoPistol = 20,
  AmmoShells = 24,
  AmmoCells = 28,
  Weapon = 32,
  WeaponsOwned = 36,
  FireCd = 40,
  MuzzleT = 44,
  PainT = 48,
  PickupT = 52,
  Keys = 60,
  Kills = 64,
  TotalEnemies = 68,
  Level = 72,
  Mode = 76,
  Ticks = 80,
  Sfx = 84,
  Score = 88,
  HitT = 92,
  MsgId = 96,
  AggroArmed = 116,
  LvlTicks = 124,
  ItemsGot = 160,
  ItemsTotal = 164,
  SecretsGot = 168,
  SecretsTotal = 172,
  Difficulty = 176,
}

export enum DoomGameMode {
  Title = 0,
  Playing = 1,
  LevelClear = 2,
  Victory = 3,
  Dead = 4,
}

export enum DoomDifficulty {
  Recruit = 0,
  Marine = 1,
  Nightmare = 2,
}

export enum DoomInputBit {
  Forward = 1,
  Back = 2,
  StrafeLeft = 4,
  StrafeRight = 8,
  TurnLeft = 16,
  TurnRight = 32,
  Fire = 64,
  Use = 128,
  Weapon1 = 256,
  Weapon2 = 512,
  Weapon3 = 1024,
  Sprint = 2048,
}

export interface DoomSectorSpec {
  readonly level: number;
  readonly code: string;
  readonly name: string;
  readonly location: string;
  readonly parSec: number;
  readonly briefing: string;
  readonly intermissionStory: string;
  readonly entryComms: string;
  readonly objectiveNoKey: string;
  readonly objectiveHasKey: string;
  readonly needsGoldKey: boolean;
  readonly switchFirst: boolean;
  readonly mapX: number;
  readonly mapY: number;
}

export const DOM_EPISODE_TITLE = 'EPISODE I: KNEE-DEEP IN THE KERNEL';
export const DOM_CAMPAIGN_PREMISE = 'Cobalt Station Breach';
export const DOM_CAMPAIGN_EPILOGUE = 'Cobalt Station Restored';

export const DOM_DIFFICULTY_LABELS: readonly string[] = ['Recruit', 'Marine', 'Nightmare'];

export const DOM_CAMPAIGN_SECTORS: readonly DoomSectorSpec[] = [
  {
    level: 0,
    code: 'E1M1',
    name: 'Cobalt Hangar',
    location: 'Docking Bay 01',
    parSec: 45,
    briefing: 'Flip West Breaker → Claim North Blue Key → Breach East Airlock.',
    intermissionStory: 'Descending to Deck 02: Memory Vault.',
    entryComms: 'E1M1 • COBALT HANGAR',
    objectiveNoKey: 'Breaker → Blue Key',
    objectiveHasKey: 'East Airlock → Exit',
    needsGoldKey: false,
    switchFirst: true,
    mapX: 34,
    mapY: 64,
  },
  {
    level: 1,
    code: 'E1M2',
    name: 'Memory Vault',
    location: 'Deck 02 Archives',
    parSec: 60,
    briefing: 'West Blue Key → Core Breaker → SE Gold Key → NE Gold Vault.',
    intermissionStory: 'Descending to Deck 03: Toxic Reactor.',
    entryComms: 'E1M2 • MEMORY VAULT',
    objectiveNoKey: 'Blue Key → Breaker → Gold Key',
    objectiveHasKey: 'Gold Vault → Exit',
    needsGoldKey: true,
    switchFirst: false,
    mapX: 102,
    mapY: 44,
  },
  {
    level: 2,
    code: 'E1M3',
    name: 'Toxic Reactor',
    location: 'Deck 03 Core Ring',
    parSec: 70,
    briefing: 'Core Breaker → Sump Blue Key → SE Gold Key → NE Reactor Lift.',
    intermissionStory: 'Descending to Deck 04: Ring-0 Foundry.',
    entryComms: 'E1M3 • TOXIC REACTOR',
    objectiveNoKey: 'Core Breaker → Blue & Gold Keys',
    objectiveHasKey: 'NE Bulkhead → Exit',
    needsGoldKey: true,
    switchFirst: true,
    mapX: 170,
    mapY: 66,
  },
  {
    level: 3,
    code: 'E1M4',
    name: 'Ring-0 Foundry',
    location: 'Deck 04 Smelters',
    parSec: 80,
    briefing: 'West Breaker → East Blue Key → North Gold Key → Freight Lift.',
    intermissionStory: 'Breaching Core Deck: Cyber Sanctum.',
    entryComms: 'E1M4 • RING-0 FOUNDRY',
    objectiveNoKey: 'Breaker → Blue & Gold Keys',
    objectiveHasKey: 'SE Freight Lift → Exit',
    needsGoldKey: true,
    switchFirst: true,
    mapX: 238,
    mapY: 44,
  },
  {
    level: 4,
    code: 'E1M5',
    name: 'Cyber Sanctum',
    location: 'Core Cathedral',
    parSec: 90,
    briefing: 'West Blue Key → East Breaker → NW Gold Key → Purge Cyber-Baron!',
    intermissionStory: DOM_CAMPAIGN_EPILOGUE,
    entryComms: 'E1M5 • CYBER SANCTUM',
    objectiveNoKey: 'Blue Key → Breaker → Gold Key',
    objectiveHasKey: 'Purge Cyber-Baron → North Portal',
    needsGoldKey: true,
    switchFirst: false,
    mapX: 306,
    mapY: 62,
  },
];

export const DOM_SECTOR_LABELS: readonly string[] = DOM_CAMPAIGN_SECTORS.map(
  s => `${s.code}: ${s.name}`
);

export const DOM_MESSAGES: Readonly<Record<number, string>> = {
  1: '+25 HP',
  2: '+SHELLS',
  3: '+CELLS',
  4: '+ARMOR',
  5: '+ BLUE KEY',
  6: '+ SHOTGUN [2]',
  7: '+ PLASMA [3]',
  8: 'LOCKED: BLUE KEY',
  9: 'DOOR OPEN',
  10: 'BOOM!',
  11: 'SECTOR CLEAR!',
  12: 'NO AMMO -> [1]',
  13: 'CYBER-BARON PURGED!',
  14: 'SECRET FOUND!',
  15: DOM_CAMPAIGN_SECTORS[0].entryComms,
  16: DOM_CAMPAIGN_SECTORS[1].entryComms,
  17: DOM_CAMPAIGN_SECTORS[2].entryComms,
  18: DOM_CAMPAIGN_SECTORS[3].entryComms,
  19: DOM_CAMPAIGN_SECTORS[4].entryComms,
  20: '+ GOLD KEY',
  21: 'LOCKED: GOLD KEY',
  22: 'BREAKER ON — GATE OPEN!',
  23: 'LOCKED: FLIP BREAKER',
};

export enum DomOverlayKind {
  None = 'none',
  Title = 'title',
  Story = 'story',
  Paused = 'paused',
  Intermission = 'intermission',
  Victory = 'victory',
  Dead = 'dead',
}

export interface DoomWasmExports {
  readonly memory: WebAssembly.Memory;
  readonly doom_init: (levelIdx: number) => number;
  readonly doom_next_level: () => number;
  readonly doom_set_difficulty?: (diff: number) => number;
  readonly doom_tick: (inputMask: number, turnDelta: number) => number;
  readonly doom_render: () => number;
  readonly doom_clear_sfx: () => number;
  readonly doom_get_state: (offset: number) => number;
  readonly doom_get_fb_ptr: () => number;
  readonly doom_get_fb_width: () => number;
  readonly doom_get_fb_height: () => number;
}

export function decodeBase64WasmBytes(b64: string): Uint8Array {
  if (!b64 || b64.startsWith('__HROS_')) return new Uint8Array(0);
  const nodeBuf = getHostGlobals().Buffer;
  if (typeof nodeBuf !== 'undefined') {
    return new Uint8Array(nodeBuf.from(b64, 'base64'));
  }
  if (typeof atob === 'function') {
    const raw = atob(b64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i) & 0xff;
    return out;
  }
  return new Uint8Array(0);
}

const DOOM_CODE_MAP: Readonly<Record<string, number>> = {
  KeyW: DoomInputBit.Forward,
  ArrowUp: DoomInputBit.Forward,
  KeyS: DoomInputBit.Back,
  ArrowDown: DoomInputBit.Back,
  KeyA: DoomInputBit.StrafeLeft,
  KeyD: DoomInputBit.StrafeRight,
  ArrowLeft: DoomInputBit.TurnLeft,
  KeyQ: DoomInputBit.TurnLeft,
  ArrowRight: DoomInputBit.TurnRight,
  KeyZ: DoomInputBit.TurnRight,
  Space: DoomInputBit.Fire,
  KeyF: DoomInputBit.Fire,
  ControlLeft: DoomInputBit.Fire,
  ControlRight: DoomInputBit.Fire,
  KeyE: DoomInputBit.Use,
  Digit1: DoomInputBit.Weapon1,
  Digit2: DoomInputBit.Weapon2,
  Digit3: DoomInputBit.Weapon3,
  ShiftLeft: DoomInputBit.Sprint,
  ShiftRight: DoomInputBit.Sprint,
};

const DOOM_KEY_MAP: Readonly<Record<string, number>> = {
  w: DoomInputBit.Forward,
  arrowup: DoomInputBit.Forward,
  s: DoomInputBit.Back,
  arrowdown: DoomInputBit.Back,
  a: DoomInputBit.StrafeLeft,
  d: DoomInputBit.StrafeRight,
  arrowleft: DoomInputBit.TurnLeft,
  q: DoomInputBit.TurnLeft,
  arrowright: DoomInputBit.TurnRight,
  z: DoomInputBit.TurnRight,
  ' ': DoomInputBit.Fire,
  f: DoomInputBit.Fire,
  control: DoomInputBit.Fire,
  e: DoomInputBit.Use,
  '1': DoomInputBit.Weapon1,
  '!': DoomInputBit.Weapon1,
  '2': DoomInputBit.Weapon2,
  '@': DoomInputBit.Weapon2,
  '3': DoomInputBit.Weapon3,
  '#': DoomInputBit.Weapon3,
  shift: DoomInputBit.Sprint,
};

export function doomKeyEventToInputBit(e: KeyboardEvent): number {
  const k = (e.key || '').toLowerCase();
  return DOOM_KEY_MAP[k] || DOOM_CODE_MAP[e.code] || 0;
}

/** Compact inline SVG badges for keycards, breaker switches, portals, weapons, and toolbar actions. */
export const DOM_HUD_SVGS = {
  keyCard: (fill: string, stroke: string, lit: boolean, dimFill: string = '#0f172a', dimStroke: string = '#475569'): string =>
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 14" width="14" height="12" style="display:inline-block;vertical-align:middle;opacity:${lit ? '1' : '0.68'};"><rect x="1" y="2" width="14" height="10" rx="1.6" fill="${lit ? fill : dimFill}" stroke="${lit ? stroke : dimStroke}" stroke-width="1.2"/><rect x="3" y="4.5" width="3.5" height="3.5" fill="${lit ? '#fef08a' : dimStroke}"/><line x1="9" y1="5" x2="13" y2="5" stroke="${lit ? '#ffffff' : dimStroke}" stroke-width="1.2"/><line x1="9" y1="8" x2="12" y2="8" stroke="${lit ? '#ffffff' : dimStroke}" stroke-width="1.2"/></svg>`,
  breaker: (lit: boolean): string =>
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="13" height="12" style="display:inline-block;vertical-align:middle;opacity:${lit ? '1' : '0.72'};"><rect x="1.5" y="1.5" width="11" height="11" rx="1.5" fill="${lit ? '#064e3b' : '#2b0f19'}" stroke="${lit ? '#34d399' : '#f43f5e'}" stroke-width="1.2"/><path d="M7.8 3.2L4.6 7.5h2.5L6.2 10.8l3.4-4.5H7.1z" fill="${lit ? '#4ade80' : '#fb7185'}"/></svg>`,
  portal: (lit: boolean): string =>
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="13" height="12" style="display:inline-block;vertical-align:middle;"><path d="M7 1L12.5 4V10L7 13L1.5 10V4Z" fill="${lit ? '#065f46' : '#0f2f1f'}" stroke="${lit ? '#4ade80' : '#22c55e'}" stroke-width="1.3"/><rect x="5" y="5" width="4" height="4" rx="2" fill="${lit ? '#86efac' : '#22c55e'}"/></svg>`,
  secretStar: (got: number, total: number): string =>
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:inline-block;vertical-align:middle;"><path d="M7 1.2L8.7 5L12.8 5.4L9.7 8.1L10.6 12.2L7 10L3.4 12.2L4.3 8.1L1.2 5.4L5.3 5Z" fill="${got >= total ? '#facc15' : '#475569'}" stroke="#fde047" stroke-width="1"/></svg>`,
  weap: (id: number, active: boolean): string => {
    const fg = active ? '#fef08a' : '#cbd5e1';
    if (id === 2) {
      return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 26 14" width="21" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M1,5h23v2.4h-13l-2.5,4.2h-4.5l1.8-4.2h-4.8z" fill="${fg}"/><rect x="11" y="7.6" width="6" height="1.8" fill="#f59e0b"/></svg>`;
    }
    if (id === 3) {
      return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 26 14" width="21" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><rect x="2" y="3.5" width="21" height="5" rx="1" fill="${fg}"/><rect x="8" y="5" width="11" height="2" fill="#38bdf8"/><path d="M5,8.5l-1.5,3.8h3.5l1.2-3.8z" fill="${fg}"/></svg>`;
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 22 14" width="18" height="12" style="display:inline-block;vertical-align:middle;pointer-events:none;"><path d="M3,4h13v3.5h-7l-1.5,4.5h-3.2l1-4.5h-2.3z" fill="${fg}"/></svg>`;
  },
  tbPlay: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:block;pointer-events:none;"><polygon points="3,2 12,7 3,12" fill="#b91c1c"/></svg>`,
  tbMapPin: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:block;pointer-events:none;"><circle cx="3" cy="9" r="2" fill="#b45309"/><circle cx="7" cy="5" r="2" fill="#2563eb"/><circle cx="11" cy="8" r="2" fill="#16a34a"/><path d="M3,9L7,5L11,8" fill="none" stroke="#334155" stroke-width="1.2"/></svg>`,
  tbRadar: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:block;pointer-events:none;"><rect x="1.5" y="1.5" width="11" height="11" fill="#0f172a" stroke="#0284c7" stroke-width="1.2"/><line x1="7" y1="2" x2="7" y2="12" stroke="#1e293b"/><line x1="2" y1="7" x2="12" y2="7" stroke="#1e293b"/><polygon points="7,4 9.5,9.5 7,8.2 4.5,9.5" fill="#4ade80"/></svg>`,
  tbAim: (locked: boolean = false): string => {
    const c = locked ? '#ffffff' : '#0f172a';
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:block;pointer-events:none;"><circle cx="7" cy="7" r="4.5" fill="none" stroke="${c}" stroke-width="1.3"/><line x1="7" y1="1" x2="7" y2="13" stroke="${c}" stroke-width="1.1"/><line x1="1" y1="7" x2="13" y2="7" stroke="${c}" stroke-width="1.1"/></svg>`;
  },
  tbSound: (on: boolean): string =>
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:block;pointer-events:none;"><polygon points="2,5 5,5 8.5,2.2 8.5,11.8 5,9 2,9" fill="${on ? '#0f172a' : '#94a3b8'}"/>${on ? '<path d="M10.2,4.5c1.3,1.3 1.3,3.7 0,5" fill="none" stroke="#0284c7" stroke-width="1.3"/>' : '<line x1="10" y1="5" x2="13" y2="9" stroke="#dc2626" stroke-width="1.4"/>'}</svg>`,
  tbCode: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" width="12" height="12" style="display:block;pointer-events:none;"><polyline points="4.8,3.5 1.8,7 4.8,10.5" fill="none" stroke="#003c74" stroke-width="1.4"/><polyline points="9.2,3.5 12.2,7 9.2,10.5" fill="none" stroke="#003c74" stroke-width="1.4"/></svg>`,
};

export function renderDomKeyBadgesHtml(keysMask: number): string {
  const hasBlue = (keysMask & 1) !== 0;
  const hasGold = (keysMask & 2) !== 0;
  const hasSw = (keysMask & 4) !== 0;
  return (
    `<span style="display:inline-flex;align-items:center;gap:2px;">` +
    DOM_HUD_SVGS.keyCard('#0284c7', '#7dd3fc', hasBlue, '#0c2138', '#38bdf8') +
    DOM_HUD_SVGS.keyCard('#d97706', '#fde047', hasGold, '#2c1d06', '#f59e0b') +
    DOM_HUD_SVGS.breaker(hasSw) +
    `</span>`
  );
}

export function renderDomObjectiveSvgStripHtml(
  level: number,
  keysMask: number,
  secretsGot: number,
  secretsTotal: number
): string {
  const sec = DOM_CAMPAIGN_SECTORS[level] || DOM_CAMPAIGN_SECTORS[0];
  const hasBlue = (keysMask & 1) !== 0;
  const hasGold = (keysMask & 2) !== 0;
  const hasSw = (keysMask & 4) !== 0;
  const blueSvg = DOM_HUD_SVGS.keyCard('#0284c7', '#7dd3fc', hasBlue, '#0c2138', '#38bdf8');
  const goldSvg = DOM_HUD_SVGS.keyCard('#d97706', '#fde047', hasGold, '#2c1d06', '#f59e0b');
  const swSvg = DOM_HUD_SVGS.breaker(hasSw);
  const allReady = hasBlue && hasSw && (!sec.needsGoldKey || hasGold);
  const arrow = `<span style="color:#64748b;font-size:8px;">&#9656;</span>`;
  const steps = sec.switchFirst
    ? [swSvg, blueSvg, ...(sec.needsGoldKey ? [goldSvg] : []), DOM_HUD_SVGS.portal(allReady)]
    : [blueSvg, swSvg, ...(sec.needsGoldKey ? [goldSvg] : []), DOM_HUD_SVGS.portal(allReady)];
  return (
    `<span style="display:inline-flex;align-items:center;gap:4px;background-color:#0b0f18;padding:1px 4px;">` +
    `<span style="color:#fde047;font-weight:bold;">${escapeHtml(sec.code)}</span>` +
    steps.join(arrow) +
    `<span style="margin-left:3px;display:inline-flex;align-items:center;gap:2px;color:#e2e8f0;">${DOM_HUD_SVGS.secretStar(secretsGot, secretsTotal)}<span>${secretsGot}/${secretsTotal}</span></span>` +
    `</span>`
  );
}

export function renderDomPausedOverlayHtml(level: number): string {
  const secLabel = DOM_SECTOR_LABELS[level] || 'E1M1';
  return (
    `<div style="font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#94a3b8;letter-spacing:2px;font-weight:bold;">D O M</div>` +
    `<div style="font-size:20px;font-weight:bold;color:#facc15;letter-spacing:1px;">PAUSED</div>` +
    `<div style="font-size:11px;color:#e2e8f0;font-family:DejaVu Sans Mono,monospace;">${escapeHtml(secLabel)} &#8226; Press P to resume</div>` +
    `<button id="doom-ov-action" style="background-color:#e3efff;border-top:2px solid #ffffff;border-left:2px solid #ffffff;border-right:2px solid #003c74;border-bottom:2px solid #003c74;color:#003c74;font-size:11px;font-weight:bold;padding:5px 18px;cursor:pointer;">Resume [P]</button>`
  );
}

export interface DoomTallyStats {
  readonly level: number;
  readonly kills: number;
  readonly totalEnemies: number;
  readonly itemsGot: number;
  readonly itemsTotal: number;
  readonly secretsGot: number;
  readonly secretsTotal: number;
  readonly lvlTicks: number;
  readonly score: number;
  readonly hasBlueKey: boolean;
}

export function formatParSeconds(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${m}:${rem < 10 ? '0' : ''}${rem}`;
}

function pctRatio(got: number, total: number): number {
  if (total <= 0) return 100;
  return Math.max(0, Math.min(100, Math.round((got * 100) / total)));
}

/** Late-90s beveled steel-and-molten-amber metallic DOM hero logo SVG. */
export function renderDomLogoSvg(widthPx: number = 196): string {
  const heightPx = Math.round((widthPx * 56) / 196);
  return `
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 62" width="${widthPx}" height="${heightPx}" style="display:block;flex-shrink:0;">
      <defs>
        <linearGradient id="domLogoSteel" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#f8fafc"/>
          <stop offset="28%" stop-color="#94a3b8"/>
          <stop offset="52%" stop-color="#e2e8f0"/>
          <stop offset="54%" stop-color="#f59e0b"/>
          <stop offset="82%" stop-color="#dc2626"/>
          <stop offset="100%" stop-color="#7f1d1d"/>
        </linearGradient>
        <linearGradient id="domLogoFrame" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#64748b"/>
          <stop offset="50%" stop-color="#1e293b"/>
          <stop offset="100%" stop-color="#475569"/>
        </linearGradient>
      </defs>
      <polygon points="10,4 210,4 218,14 214,50 198,59 22,59 6,50 2,14" fill="url(#domLogoFrame)" stroke="#f59e0b" stroke-width="1.6"/>
      <polygon points="13,7 207,7 213,15 210,47 196,55 24,55 10,47 7,15" fill="#0b0f17" stroke="#334155" stroke-width="1"/>
      <circle cx="15" cy="14" r="2" fill="#94a3b8"/><circle cx="205" cy="14" r="2" fill="#94a3b8"/>
      <circle cx="23" cy="48" r="2" fill="#94a3b8"/><circle cx="197" cy="48" r="2" fill="#94a3b8"/>
      <!-- Chamfered Letter D -->
      <path d="M26,12 L62,12 L74,22 L74,40 L62,50 L26,50 Z M41,22 L41,40 L55,40 L59,36 L59,26 L55,22 Z" fill="#05070b" transform="translate(2,2)"/>
      <path d="M26,12 L62,12 L74,22 L74,40 L62,50 L26,50 Z M41,22 L41,40 L55,40 L59,36 L59,26 L55,22 Z" fill="url(#domLogoSteel)" stroke="#fef08a" stroke-width="1.1" fill-rule="evenodd"/>
      <!-- Chamfered Letter O with Tactical Reticle -->
      <path d="M84,21 L94,12 L126,12 L136,21 L136,41 L126,50 L94,50 L84,41 Z M99,23 L99,39 L121,39 L121,23 Z" fill="#05070b" transform="translate(2,2)"/>
      <path d="M84,21 L94,12 L126,12 L136,21 L136,41 L126,50 L94,50 L84,41 Z M99,23 L99,39 L121,39 L121,23 Z" fill="url(#domLogoSteel)" stroke="#fef08a" stroke-width="1.1" fill-rule="evenodd"/>
      <line x1="110" y1="25" x2="110" y2="37" stroke="#ef4444" stroke-width="1.4"/>
      <line x1="103" y1="31" x2="117" y2="31" stroke="#ef4444" stroke-width="1.4"/>
      <circle cx="110" cy="31" r="2.2" fill="#fef08a"/>
      <!-- Chamfered Letter M -->
      <path d="M146,50 L146,12 L162,12 L171,28 L180,12 L196,12 L196,50 L182,50 L182,30 L171,45 L160,30 L160,50 Z" fill="#05070b" transform="translate(2,2)"/>
      <path d="M146,50 L146,12 L162,12 L171,28 L180,12 L196,12 L196,50 L182,50 L182,30 L171,45 L160,30 L160,50 Z" fill="url(#domLogoSteel)" stroke="#fef08a" stroke-width="1.1"/>
    </svg>
  `;
}

/** Iconic desktop boxed-game emblem SVG badge for the Cobalt Desktop shortcut. */
export function renderDomDesktopBadgeHtml(fallbackIconSvg: string): string {
  return `<div class="app-icon-wrapper" style="background:#1b1218;border:2px solid #f59e0b;border-bottom-color:#7f1d1d;border-right-color:#7f1d1d;padding:0;overflow:hidden;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="28" height="28" style="display:block;pointer-events:none;"><rect x="0" y="0" width="32" height="32" fill="#2a0a0d"/><polygon points="2,2 30,2 30,22 26,24 6,24 2,22" fill="#111827" stroke="#94a3b8" stroke-width="0.9"/><path d="M8,21 L9.2,9.5 L12.8,5.5 L19.2,5.5 L22.8,9.5 L24,21 L19.8,23.5 L12.2,23.5 Z" fill="#475569" stroke="#e2e8f0" stroke-width="0.9"/><polygon points="10.2,11.8 21.8,11.8 20.2,16.5 11.8,16.5" fill="#f59e0b" stroke="#7c2d12" stroke-width="0.7"/><polygon points="11.4,12.5 19.2,12.5 18.2,14.2 12,14.2" fill="#fef08a"/><rect x="13" y="18.2" width="6" height="2.8" fill="#0f172a"/><line x1="14.6" y1="18.6" x2="14.6" y2="20.6" stroke="#ef4444" stroke-width="1"/><line x1="17.4" y1="18.6" x2="17.4" y2="20.6" stroke="#ef4444" stroke-width="1"/><rect x="1" y="23.5" width="30" height="7.5" fill="#7f1d1d" stroke="#f59e0b" stroke-width="0.8"/><text x="16" y="29.4" text-anchor="middle" fill="#fef08a" font-family="DejaVu Sans Mono,monospace" font-size="6.8" font-weight="bold" letter-spacing="1.2">DOM</text></svg><span style="display:none;">${fallbackIconSvg}</span></div>`;
}

/** Illustrated 5-Sector Orbital Station Facility Map SVG for Intermission & Story Dossier. */
export function renderCampaignFacilityMapSvg(
  currentLevel: number,
  clearedUpTo: number,
  allCleared: boolean
): string {
  const conduits = DOM_CAMPAIGN_SECTORS.slice(0, -1)
    .map((sec, idx) => {
      const next = DOM_CAMPAIGN_SECTORS[idx + 1];
      const lit = allCleared || idx <= clearedUpTo;
      return `<line x1="${sec.mapX}" y1="${sec.mapY}" x2="${next.mapX}" y2="${next.mapY}" stroke="${lit ? '#4ade80' : '#475569'}" stroke-width="${lit ? 2.4 : 1.6}" stroke-dasharray="${lit ? '' : '4 3'}"/>`;
    })
    .join('');

  const nodes = DOM_CAMPAIGN_SECTORS.map(sec => {
    const isCleared = allCleared || sec.level <= clearedUpTo;
    const isCurrent = !allCleared && sec.level === currentLevel;
    const fill = isCleared ? '#15803d' : isCurrent ? '#b45309' : '#1e293b';
    const stroke = isCleared ? '#86efac' : isCurrent ? '#facc15' : '#64748b';
    const halo = isCurrent
      ? `<circle cx="${sec.mapX}" cy="${sec.mapY}" r="14" fill="none" stroke="#facc15" stroke-width="1.3" stroke-dasharray="3 2"/>`
      : '';
    const isBossNode = !isCleared && sec.level === 4;
    const glyph = isCleared ? '&#10003;' : isBossNode ? '&#9760;' : String(sec.level + 1);
    const glyphSz = isBossNode ? '12' : '9';
    const glyphDy = isBossNode ? '4.2' : '3.5';
    const labelY = sec.mapY > 52 ? sec.mapY + 21 : sec.mapY - 19;
    return (
      `<g class="doom-sector-chip" data-sector="${sec.level}" style="cursor:pointer;">` +
      `${halo}` +
      `<circle cx="${sec.mapX}" cy="${sec.mapY}" r="10" fill="${fill}" stroke="${stroke}" stroke-width="1.6"/>` +
      `<text x="${sec.mapX}" y="${sec.mapY + Number(glyphDy)}" text-anchor="middle" fill="#ffffff" font-family="DejaVu Sans Mono,monospace" font-size="${glyphSz}" font-weight="bold">${glyph}</text>` +
      `<text x="${sec.mapX}" y="${labelY}" text-anchor="middle" fill="${isCurrent ? '#fde047' : isCleared ? '#86efac' : '#94a3b8'}" font-family="DejaVu Sans Mono,monospace" font-size="7.5" font-weight="bold">${sec.code}</text>` +
      `</g>`
    );
  }).join('');

  return `
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 340 100" width="320" height="90" style="display:block;max-width:100%;height:auto;background:#090e18;border:1px solid #334155;">
      <line x1="0" y1="24" x2="340" y2="24" stroke="#131c2e" stroke-width="1"/>
      <line x1="0" y1="50" x2="340" y2="50" stroke="#131c2e" stroke-width="1"/>
      <line x1="0" y1="76" x2="340" y2="76" stroke="#131c2e" stroke-width="1"/>
      <text x="6" y="11" fill="#64748b" font-family="DejaVu Sans Mono,monospace" font-size="6.8" letter-spacing="0.8">COBALT ORBITAL STATION — SECTOR TRANSIT GRID</text>
      ${conduits}
      ${nodes}
    </svg>
  `;
}

/** Renders the Campaign Title Overlay — Icon-first SVG Station Map, Skill Icons & 1-Click Play. */
export function renderDomTitleOverlayHtml(difficulty: DoomDifficulty): string {
  const diffIcons = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="11" height="11" style="vertical-align:-1px;margin-right:3px;"><path d="M6,1L10.5,2.8V6.2C10.5,8.8,8.5,10.6,6,11.4C3.5,10.6,1.5,8.8,1.5,6.2V2.8Z" fill="#38bdf8"/></svg>`,
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="11" height="11" style="vertical-align:-1px;margin-right:3px;"><path d="M2,9L3,3.5L6,1.5L9,3.5L10,9Z" fill="#f59e0b"/><rect x="3.5" y="4.5" width="5" height="2" fill="#fef08a"/></svg>`,
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" width="11" height="11" style="vertical-align:-1px;margin-right:3px;"><circle cx="6" cy="5" r="3.8" fill="#f87171"/><rect x="4.2" y="7.8" width="3.6" height="2.4" fill="#fca5a5"/><circle cx="4.7" cy="5" r="0.9" fill="#0f172a"/><circle cx="7.3" cy="5" r="0.9" fill="#0f172a"/></svg>`,
  ];
  const diffBtns = DOM_DIFFICULTY_LABELS.map((label, idx) => {
    const active = idx === difficulty;
    const bg = active ? '#b45309' : '#1e293b';
    const bdr = active ? '#facc15' : '#475569';
    const fg = active ? '#fef08a' : '#cbd5e1';
    return `<button class="doom-diff-btn" data-diff="${idx}" style="background-color:${bg};border:1px solid ${bdr};color:${fg};font-family:DejaVu Sans Mono,monospace;font-size:9px;font-weight:bold;padding:3px 8px;cursor:pointer;display:inline-flex;align-items:center;">${diffIcons[idx]}${label}</button>`;
  }).join('');

  const sectorChips = DOM_CAMPAIGN_SECTORS.map(
    s =>
      `<button class="doom-sector-chip" data-sector="${s.level}" title="${escapeHtml(s.code + ': ' + s.name)}" style="background-color:#131c2e;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:8.5px;font-weight:bold;padding:2px 7px;cursor:pointer;">${s.code}</button>`
  ).join('');

  return `
    <div style="display:flex;flex-direction:column;align-items:center;gap:6px;max-width:430px;width:100%;">
      ${renderDomLogoSvg(176)}
      ${renderCampaignFacilityMapSvg(0, -1, false)}
      <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;justify-content:center;">
        ${diffBtns}
      </div>
      <button id="doom-ov-action" style="background-color:#b91c1c;border-top:2px solid #fca5a5;border-left:2px solid #fca5a5;border-right:2px solid #450a0a;border-bottom:2px solid #450a0a;color:#fef08a;font-family:DejaVu Sans Mono,monospace;font-size:12px;font-weight:bold;padding:6px 26px;letter-spacing:1px;cursor:pointer;">&#9654; PLAY</button>
      <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;justify-content:center;">
        ${sectorChips}
      </div>
    </div>
  `;
}

/** Renders the Seamless Visual Sector Transit Screen (auto-warps into next level!). */
export function renderDomIntermissionOverlayHtml(stats: DoomTallyStats, timeStr: string): string {
  const sec = DOM_CAMPAIGN_SECTORS[stats.level] || DOM_CAMPAIGN_SECTORS[0];
  const nextSec = DOM_CAMPAIGN_SECTORS[stats.level + 1] || DOM_CAMPAIGN_SECTORS[0];
  const killsPct = pctRatio(stats.kills, stats.totalEnemies);
  const itemsPct = pctRatio(stats.itemsGot, stats.itemsTotal);
  const secretsPct = pctRatio(stats.secretsGot, stats.secretsTotal);
  const parStr = formatParSeconds(sec.parSec);
  const statBox = (label: string, val: string, color: string): string =>
    `<div style="flex:1;min-width:60px;background-color:#0b111d;border:1px solid #334155;padding:3px 4px;text-align:center;">` +
    `<div style="font-size:12px;font-weight:bold;color:${color};font-variant-numeric:tabular-nums;">${val}</div>` +
    `<div style="font-size:7px;color:#94a3b8;letter-spacing:0.5px;">${label}</div></div>`;

  return `
    <div style="display:flex;flex-direction:column;align-items:center;gap:6px;max-width:440px;width:100%;">
      <div style="font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#86efac;letter-spacing:1.2px;font-weight:bold;">${escapeHtml(sec.code)} &#10003; &#8594; ${escapeHtml(nextSec.code)}: ${escapeHtml(nextSec.name.toUpperCase())}</div>
      ${renderCampaignFacilityMapSvg(nextSec.level, sec.level, false)}
      <div style="display:flex;gap:4px;width:100%;font-family:DejaVu Sans Mono,monospace;">
        ${statBox('KILLS', `${killsPct}%`, '#f87171')}
        ${statBox('ITEMS', `${itemsPct}%`, '#38bdf8')}
        ${statBox('SECRETS', `${secretsPct}%`, '#facc15')}
        ${statBox('TIME', `${timeStr}/${parStr}`, '#e2e8f0')}
        ${statBox('SCORE', String(stats.score), '#4ade80')}
      </div>
      <button id="doom-ov-action" style="background-color:#15803d;border-top:2px solid #86efac;border-left:2px solid #86efac;border-right:2px solid #052e16;border-bottom:2px solid #052e16;color:#ffffff;font-family:DejaVu Sans Mono,monospace;font-size:11px;font-weight:bold;padding:5px 20px;cursor:pointer;">&#9654; ${escapeHtml(nextSec.code)}: ${escapeHtml(nextSec.name)}</button>
    </div>
  `;
}

/** Renders the Campaign Victory Screen after clearing E1M5. */
export function renderDomVictoryOverlayHtml(stats: DoomTallyStats, timeStr: string): string {
  const killsPct = pctRatio(stats.kills, stats.totalEnemies);
  const secretsPct = pctRatio(stats.secretsGot, stats.secretsTotal);
  return `
    <div style="display:flex;flex-direction:column;align-items:center;gap:6px;max-width:440px;width:100%;">
      ${renderDomLogoSvg(152)}
      <div style="font-family:DejaVu Sans Mono,monospace;font-size:11.5px;font-weight:bold;color:#facc15;letter-spacing:1.1px;">EPISODE I COMPLETE &#8212; KERNEL PURGED!</div>
      ${renderCampaignFacilityMapSvg(4, 4, true)}
      <div style="font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#e2e8f0;font-variant-numeric:tabular-nums;">
        Kills ${killsPct}% &#8226; Secrets ${secretsPct}% &#8226; ${timeStr} &#8226; ${stats.score} pts
      </div>
      <button id="doom-ov-action" style="background-color:#b45309;border-top:2px solid #fde047;border-left:2px solid #fde047;border-right:2px solid #451a03;border-bottom:2px solid #451a03;color:#ffffff;font-family:DejaVu Sans Mono,monospace;font-size:11px;font-weight:bold;padding:5px 20px;cursor:pointer;">Play Campaign Again</button>
    </div>
  `;
}

/** Renders the Visual Station Map & Puzzle Legend Modal (Toolbar Map-Pin button / H). */
export function renderDomStoryDossierHtml(stats: DoomTallyStats): string {
  const sec = DOM_CAMPAIGN_SECTORS[stats.level] || DOM_CAMPAIGN_SECTORS[0];
  return `
    <div style="display:flex;flex-direction:column;align-items:center;gap:6px;max-width:436px;width:100%;">
      <div style="font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#facc15;letter-spacing:1.1px;font-weight:bold;">${escapeHtml(sec.code)}: ${escapeHtml(sec.name.toUpperCase())} &#8226; PAR ${formatParSeconds(sec.parSec)}</div>
      ${renderCampaignFacilityMapSvg(sec.level, sec.level - 1, false)}
      <div style="display:flex;align-items:center;justify-content:center;gap:10px;background-color:#0b111d;border:1px solid #334155;padding:5px 10px;font-family:DejaVu Sans Mono,monospace;font-size:9px;width:100%;box-sizing:border-box;">
        <span>${DOM_HUD_SVGS.breaker(true)} Breaker</span>
        <span>${DOM_HUD_SVGS.keyCard('#0284c7', '#7dd3fc', true)} Blue</span>
        <span>${DOM_HUD_SVGS.keyCard('#d97706', '#fde047', true)} Gold</span>
        <span>${DOM_HUD_SVGS.portal(true)} Portal</span>
        <span style="color:#facc15;">${DOM_HUD_SVGS.secretStar(stats.secretsGot, stats.secretsTotal)} ${stats.secretsGot}/${stats.secretsTotal}</span>
      </div>
      <div style="display:flex;gap:8px;">
        <button id="doom-ov-action" style="background-color:#1d4ed8;border:1px solid #93c5fd;color:#ffffff;font-family:DejaVu Sans Mono,monospace;font-size:10.5px;font-weight:bold;padding:4px 16px;cursor:pointer;">&#9654; Resume</button>
        <button id="doom-ov-title-btn" style="background-color:#1e293b;border:1px solid #64748b;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:10px;font-weight:bold;padding:4px 10px;cursor:pointer;">Sectors</button>
      </div>
    </div>
  `;
}

/** Renders the KIA / Fragged Overlay with instant respawn or briefing return. */
export function renderDomDeadOverlayHtml(stats: DoomTallyStats, isTouch: boolean): string {
  const sec = DOM_CAMPAIGN_SECTORS[stats.level] || DOM_CAMPAIGN_SECTORS[0];
  return `
    <div style="display:flex;flex-direction:column;align-items:center;gap:8px;max-width:410px;width:100%;">
      <div style="font-family:DejaVu Sans Mono,monospace;font-size:9.5px;color:#fca5a5;letter-spacing:1.8px;font-weight:bold;">SIGNAL LOST &#8226; ${escapeHtml(sec.code)}</div>
      <div style="font-size:20px;font-weight:bold;color:#f87171;letter-spacing:1.2px;">YOU WERE FRAGGED</div>
      <div style="font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#e2e8f0;font-variant-numeric:tabular-nums;">
        ${escapeHtml(sec.code)}: ${escapeHtml(sec.name)} &#8226; Kills: ${stats.kills}/${stats.totalEnemies} &#8226; Secrets: ${stats.secretsGot}/${stats.secretsTotal} &#8226; Score: ${stats.score}
      </div>
      <div style="display:flex;gap:8px;">
        <button id="doom-ov-action" style="background-color:#b91c1c;border-top:2px solid #fca5a5;border-left:2px solid #fca5a5;border-right:2px solid #450a0a;border-bottom:2px solid #450a0a;color:#ffffff;font-family:DejaVu Sans Mono,monospace;font-size:11px;font-weight:bold;padding:5px 18px;cursor:pointer;">${isTouch ? 'Respawn' : 'Respawn [R]'}</button>
        <button id="doom-ov-title-btn" style="background-color:#1e293b;border:1px solid #64748b;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:10px;font-weight:bold;padding:5px 12px;cursor:pointer;">Campaign Menu</button>
      </div>
    </div>
  `;
}

/** Draws the expressive 42x34 late-90s HUD marine mugshot with eye glances, pickup grin & battle wear. */
export function drawMarineFace(
  ctx: CanvasRenderingContext2D,
  hp: number,
  painT: number,
  firing: boolean,
  mode: DoomGameMode,
  pickupT: number = 0,
  glanceDir: number = 0
): void {
  const w = DOOM_FACE_WIDTH;
  const h = DOOM_FACE_HEIGHT;
  ctx.fillStyle = '#0c111a';
  ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = '#5a687c';
  ctx.lineWidth = 1;
  ctx.strokeRect(0.5, 0.5, w - 1, h - 1);
  ctx.fillStyle = '#18202c';
  ctx.fillRect(2, 2, w - 4, h - 4);
  const dead = mode === DoomGameMode.Dead;
  const grin = pickupT > 0 && !dead && painT <= 0;
  const skinBase = dead ? '#8b95a5' : painT > 0 ? '#f0958f' : hp <= 25 ? '#c68f6b' : '#e2ae78';
  const skinHi = dead ? '#aeb8c6' : painT > 0 ? '#ffc4bf' : hp <= 25 ? '#dfa884' : '#f7cfa5';
  const skinSh = dead ? '#5b6472' : painT > 0 ? '#b24b47' : hp <= 25 ? '#87553b' : '#9c683d';

  // Armored tactical collar & shoulder pads
  ctx.fillStyle = '#2a3444';
  ctx.fillRect(6, 27, 30, 5);
  ctx.fillStyle = '#475569';
  ctx.fillRect(7, 27, 8, 2);
  ctx.fillRect(27, 27, 8, 2);
  ctx.fillStyle = skinSh;
  ctx.fillRect(15, 25, 12, 4);

  // Sculpted cranium, cheekbones & jaw
  ctx.fillStyle = '#11161f';
  ctx.fillRect(9, 4, 24, 22);
  ctx.fillRect(11, 25, 20, 3);
  ctx.fillStyle = skinSh;
  ctx.fillRect(10, 5, 22, 20);
  ctx.fillRect(12, 24, 18, 3);
  ctx.fillStyle = skinBase;
  ctx.fillRect(11, 6, 19, 18);
  ctx.fillRect(13, 23, 15, 3);
  ctx.fillStyle = skinHi;
  ctx.fillRect(12, 7, 15, 4);
  ctx.fillRect(12, 16, 4, 3);
  ctx.fillRect(25, 16, 4, 3);
  ctx.fillRect(19, 12, 4, 6);
  ctx.fillStyle = skinSh;
  ctx.fillRect(18, 18, 6, 2);

  // Beveled Space Marine combat helmet dome + specular ridge + cheek guards
  ctx.fillStyle = '#1e293b';
  ctx.fillRect(7, 2, 28, 7);
  ctx.fillRect(7, 8, 4, 9);
  ctx.fillRect(31, 8, 4, 9);
  ctx.fillStyle = '#475569';
  ctx.fillRect(9, 3, 24, 2.5);
  ctx.fillStyle = '#cbd5e1';
  ctx.fillRect(12, 3, 10, 1.2);
  ctx.fillStyle = '#f59e0b';
  ctx.fillRect(19, 4, 4, 2);

  // Progressive battle scars / blood streaks
  if (hp <= 60 && !dead && mode !== DoomGameMode.Victory) {
    ctx.fillStyle = '#7f1d1d';
    ctx.fillRect(12, 10, 2, 3);
    ctx.fillRect(26, 17, 3, 1.5);
  }
  if (hp <= 28 && !dead && mode !== DoomGameMode.Victory) {
    ctx.fillStyle = '#991b1b';
    ctx.fillRect(25, 9, 3, 4);
    ctx.fillRect(26, 13, 2, 5);
    ctx.fillRect(13, 19, 2, 4);
  }

  if (dead) {
    ctx.fillStyle = '#0f172a';
    for (let i = 0; i < 4; i++) {
      ctx.fillRect(13 + i, 12 + i, 1.5, 1.5);
      ctx.fillRect(16 - i, 12 + i, 1.5, 1.5);
      ctx.fillRect(24 + i, 12 + i, 1.5, 1.5);
      ctx.fillRect(27 - i, 12 + i, 1.5, 1.5);
    }
    ctx.fillStyle = '#334155';
    ctx.fillRect(15, 22, 12, 2);
    return;
  }

  // Furrowed brow shadow
  ctx.fillStyle = '#291a12';
  ctx.fillRect(12, 11, 7, 1.6);
  ctx.fillRect(23, 11, 7, 1.6);

  if (mode === DoomGameMode.Victory) {
    ctx.fillStyle = '#090d14';
    ctx.fillRect(11, 11, 9, 5.5);
    ctx.fillRect(22, 11, 9, 5.5);
    ctx.fillRect(20, 12, 2, 2);
    ctx.fillStyle = '#38bdf8';
    ctx.fillRect(12, 12, 5, 1.6);
    ctx.fillRect(23, 12, 5, 1.6);
  } else {
    const pxOff = firing || painT > 0 ? 0 : glanceDir;
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(13, 13, 5, 2.5);
    ctx.fillRect(24, 13, 5, 2.5);
    ctx.fillStyle = firing ? '#dc2626' : '#0f172a';
    ctx.fillRect(14.5 + pxOff, 13.2, 2, 2.2);
    ctx.fillRect(25.5 + pxOff, 13.2, 2, 2.2);
  }

  // Expressive mouth (pain shout / firing grit / evil pickup grin / stoic smirk / bruised)
  if (painT > 0) {
    ctx.fillStyle = '#450a0a';
    ctx.fillRect(15, 20.5, 12, 4.5);
    ctx.fillStyle = '#fca5a5';
    ctx.fillRect(17, 22.5, 8, 1.5);
  } else if (firing) {
    ctx.fillStyle = '#111827';
    ctx.fillRect(14, 21, 14, 4);
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(15, 22, 12, 2);
  } else if (grin) {
    ctx.fillStyle = '#111827';
    ctx.fillRect(14, 21, 14, 3.2);
    ctx.fillStyle = '#fef08a';
    ctx.fillRect(15, 21.6, 12, 1.8);
  } else if (hp > 55) {
    ctx.fillStyle = '#4a2511';
    ctx.fillRect(16, 22, 9, 1.5);
    ctx.fillRect(25, 21, 2, 1.5);
  } else {
    ctx.fillStyle = '#5c1919';
    ctx.fillRect(16, 22, 10, 1.5);
    ctx.fillRect(14, 23, 2, 1.5);
    ctx.fillRect(26, 23, 2, 1.5);
  }
}

export function computeMinimapDigest(
  mem32: Int32Array,
  pxQ6: number,
  pyQ6: number,
  angQ5: number,
  level: number,
  kills: number
): number {
  let h = (level * 31 + kills * 131 + pxQ6 * 977 + pyQ6 * 1999 + angQ5 * 3571 + (mem32[(MEM_STATE_BASE + DoomStateOffset.Keys) >> 2] * 577)) | 0;
  const seenOff = MEM_SEEN_BASE >> 2;
  const mapOff = MEM_MAP_BASE >> 2;
  const doorOff = MEM_DOOR_BASE >> 2;
  for (let idx = 0; idx < DOOM_MAP_SIZE * DOOM_MAP_SIZE; idx++) {
    const s = mem32[seenOff + idx];
    if (s !== 0) {
      const tile = mem32[mapOff + idx];
      const openBit =
        (tile === 4 || tile === 6 || tile === 8 || tile === 9 || tile === 11) && (mem32[doorOff + idx] & 511) >= 200 ? 4 : 0;
      h = (Math.imul(h, MINIMAP_HASH_MUL) + (idx << 3) + s + openBit) | 0;
    }
  }
  for (let i = 0; i < DOOM_MAX_ITEMS; i++) {
    if (mem32[(MEM_ITEMS_BASE + i * 24) >> 2]) {
      h = (Math.imul(h, MINIMAP_HASH_MUL) + i + 1) | 0;
    }
  }
  for (let i = 0; i < DOOM_MAX_ENEMIES; i++) {
    const base = (MEM_ENEMIES_BASE + i * 40) >> 2;
    if (!mem32[base] || mem32[base + 6] === 5) continue;
    const tx = mem32[base + 2] >> 10;
    const ty = mem32[base + 3] >> 10;
    const kind = mem32[base + 1];
    const seen = mem32[seenOff + ty * DOOM_MAP_SIZE + tx];
    if (kind === 4 ? seen === 0 : seen !== 2) continue;
    const mixed =
      (Math.imul(mem32[base + 2] >> 6, MINIMAP_HASH_X_MUL) +
        Math.imul(mem32[base + 3] >> 6, MINIMAP_HASH_Y_MUL) +
        Math.imul(mem32[base + 6], MINIMAP_HASH_ST_MUL) +
        i +
        1) |
      0;
    h = (Math.imul(h, MINIMAP_HASH_MUL) + mixed) | 0;
  }
  for (let i = 0; i < DOOM_MAX_PROJ; i++) {
    const base = (MEM_PROJ_BASE + i * 32) >> 2;
    if (!mem32[base]) continue;
    const mixed =
      (Math.imul(mem32[base + 2] >> 6, MINIMAP_HASH_X_MUL) +
        Math.imul(mem32[base + 3] >> 6, MINIMAP_HASH_Y_MUL) +
        i +
        1) |
      0;
    h = (Math.imul(h, MINIMAP_HASH_MUL) + mixed) | 0;
  }
  return h;
}

/** Renders the 1:1 SSoT Fog-of-War Automap (secret walls stay disguised until pushed open!). */
export function renderMinimapFromWasm(ctx: CanvasRenderingContext2D, mem32: Int32Array): void {
  const cell = MINIMAP_CELL_PX;
  const side = DOOM_MAP_SIZE * cell;
  ctx.fillStyle = '#060910';
  ctx.fillRect(0, 0, side, side);
  const seenOff = MEM_SEEN_BASE >> 2;
  const mapOff = MEM_MAP_BASE >> 2;
  const doorOff = MEM_DOOR_BASE >> 2;
  const lv = mem32[(MEM_STATE_BASE + DoomStateOffset.Level) >> 2];
  for (let y = 0; y < DOOM_MAP_SIZE; y++) {
    for (let x = 0; x < DOOM_MAP_SIZE; x++) {
      const idx = y * DOOM_MAP_SIZE + x;
      const seen = mem32[seenOff + idx];
      if (seen === 0) continue;
      const tile = mem32[mapOff + idx];
      const rx = x * cell;
      const ry = y * cell;
      if (tile === 0) {
        ctx.fillStyle = seen === 2 ? '#131c2e' : '#0c1220';
        ctx.fillRect(rx, ry, cell, cell);
        continue;
      }
      if (tile === 8) {
        const openQ8 = mem32[doorOff + idx] & 511;
        if (openQ8 >= 200) {
          ctx.fillStyle = '#713f12';
          ctx.fillRect(rx, ry, cell, cell);
          continue;
        }
        // Disguised secret wall matches biome wall color on minimap until discovered!
        ctx.fillStyle =
          lv === 2
            ? seen === 2 ? '#15803d' : '#14532d'
            : lv >= 3
            ? seen === 2 ? '#b91c1c' : '#7f1d1d'
            : seen === 2 ? '#64748b' : '#334155';
        ctx.fillRect(rx, ry, cell - 1, cell - 1);
        continue;
      }
      if (tile === 4 || tile === 6 || tile === 9 || tile === 11) {
        const openQ8 = mem32[doorOff + idx] & 511;
        if (openQ8 >= 200) {
          ctx.fillStyle = '#1e293b';
          ctx.fillRect(rx, ry, cell, cell);
          continue;
        }
        ctx.fillStyle = tile === 6 ? '#3b82f6' : tile === 9 ? '#f59e0b' : tile === 11 ? '#ef4444' : '#facc15';
        ctx.fillRect(rx, ry + 1, cell - 1, cell - 3);
        continue;
      }
      if (tile === 10) {
        const swOn = (mem32[(MEM_STATE_BASE + DoomStateOffset.Keys) >> 2] & 4) !== 0;
        ctx.fillStyle = swOn ? '#22c55e' : '#f43f5e';
        ctx.fillRect(rx + 1, ry + 1, cell - 2, cell - 2);
        continue;
      }
      if (tile === 7) {
        ctx.fillStyle = '#92400e';
        ctx.fillRect(rx, ry, cell - 1, cell - 1);
        ctx.fillStyle = '#fbbf24';
        ctx.fillRect(rx + 1, ry + 1, cell - 3, cell - 3);
        ctx.fillStyle = '#1e293b';
        ctx.fillRect(rx + 2, ry + 2, cell - 5, cell - 5);
        continue;
      }
      ctx.fillStyle =
        tile === 5
          ? '#22c55e'
          : tile === 2
          ? seen === 2 ? '#b91c1c' : '#7f1d1d'
          : tile === 3
          ? seen === 2 ? '#15803d' : '#14532d'
          : seen === 2 ? '#64748b' : '#334155';
      ctx.fillRect(rx, ry, cell - 1, cell - 1);
    }
  }
  for (let i = 0; i < DOOM_MAX_ITEMS; i++) {
    const b = (MEM_ITEMS_BASE + i * 24) >> 2;
    if (!mem32[b]) continue;
    const wx = mem32[b + 2];
    const wy = mem32[b + 3];
    if (mem32[seenOff + (wy >> 10) * DOOM_MAP_SIZE + (wx >> 10)] === 0) continue;
    const kind = mem32[b + 1];
    const ix = (wx * cell) / 1024;
    const iy = (wy * cell) / 1024;
    ctx.fillStyle = kind === 5 ? '#38bdf8' : kind === 8 ? '#fbbf24' : kind === 1 ? '#f8fafc' : kind >= 6 ? '#a855f7' : '#fde047';
    ctx.fillRect(ix - 1, iy - 1, 3, 3);
  }
  for (let i = 0; i < DOOM_MAX_ENEMIES; i++) {
    const b = (MEM_ENEMIES_BASE + i * 40) >> 2;
    if (!mem32[b] || mem32[b + 6] === 5) continue;
    const wx = mem32[b + 2];
    const wy = mem32[b + 3];
    const seen = mem32[seenOff + (wy >> 10) * DOOM_MAP_SIZE + (wx >> 10)];
    const kind = mem32[b + 1];
    if (kind === 4) {
      if (seen === 0) continue;
      const ex = (wx * cell) / 1024;
      const ey = (wy * cell) / 1024;
      ctx.fillStyle = '#fb923c';
      ctx.fillRect(ex - 1, ey - 2, 2, 4);
      ctx.fillRect(ex - 2, ey - 1, 4, 2);
      continue;
    }
    if (seen !== 2) continue;
    const ex = (wx * cell) / 1024;
    const ey = (wy * cell) / 1024;
    ctx.fillStyle = kind === 5 ? '#facc15' : '#ef4444';
    const sz = kind === 5 ? 5 : 4;
    ctx.fillRect(ex - sz / 2, ey - sz / 2, sz, sz);
  }
  for (let i = 0; i < DOOM_MAX_PROJ; i++) {
    const b = (MEM_PROJ_BASE + i * 32) >> 2;
    if (!mem32[b]) continue;
    const px = (mem32[b + 2] * cell) / 1024;
    const py = (mem32[b + 3] * cell) / 1024;
    ctx.fillStyle = mem32[b + 1] === 1 ? '#38bdf8' : '#ffffff';
    ctx.fillRect(px - 1, py - 1, 2, 2);
  }
  const px = (mem32[(MEM_STATE_BASE + DoomStateOffset.Px) >> 2] * cell) / 1024;
  const py = (mem32[(MEM_STATE_BASE + DoomStateOffset.Py) >> 2] * cell) / 1024;
  const angRad = ((mem32[(MEM_STATE_BASE + DoomStateOffset.Angle) >> 2] & 4095) * Math.PI * 2) / 4096;
  ctx.fillStyle = '#4ade80';
  ctx.fillRect(px - 2, py - 2, 4, 4);
  ctx.strokeStyle = '#4ade80';
  ctx.lineWidth = 1.4;
  ctx.beginPath();
  ctx.moveTo(px, py);
  ctx.lineTo(px + Math.cos(angRad) * 8, py + Math.sin(angRad) * 8);
  ctx.stroke();
}

export function renderDoomHtml(): string {
  const btnCss =
    'color:#0f172a;font-size:10px;font-weight:bold;height:20px;line-height:17px;padding:0 5px;white-space:nowrap;box-sizing:border-box;cursor:pointer;';
  const padBtnCss =
    'color:#0f172a;font-size:9px;font-weight:bold;height:18px;line-height:15px;padding:0 5px;white-space:nowrap;flex-shrink:0;box-sizing:border-box;cursor:pointer;touch-action:none;';
  const deckBtnCss =
    'background-color:#1e293b;border-top:1px solid #475569;border-left:1px solid #475569;border-right:1px solid #0f172a;border-bottom:1px solid #0f172a;color:#e2e8f0;font-size:12px;font-weight:bold;min-width:46px;min-height:44px;border-radius:4px;display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;cursor:pointer;touch-action:none;user-select:none;';
  const isRgb = isStandardRgbBrowser();
  const overlayBg = isRgb ? 'rgba(7,11,19,0.88)' : '#0b101a';
  const bannerBg = isRgb ? 'rgba(15,23,42,0.92)' : '#0f172a';
  const objBg = isRgb ? 'rgba(11,15,24,0.86)' : '#0b0f18';
  const sectorOptions = DOM_CAMPAIGN_SECTORS.map(
    s => `<option value="${s.level}">${escapeHtml(s.code)}: ${escapeHtml(s.name)}</option>`
  ).join('');
  return `
    <div id="doom-root" style="width:100%;height:100%;display:flex;flex-direction:column;background-color:#ece9d8;color:#0f172a;font-family:DejaVu Sans,sans-serif;box-sizing:border-box;user-select:none;overflow:hidden;">
      <!-- Cobalt Classic Icon Toolbar -->
      <div style="flex:0 0 26px;background-color:#ece9d8;border-bottom:1px solid #aca899;padding:2px 6px;display:flex;align-items:center;gap:3px;box-sizing:border-box;overflow:hidden;">
        <button id="doom-btn-new" class="doom-tb-btn" title="Campaign Menu" style="${btnCss}display:inline-flex;align-items:center;gap:3px;">${DOM_HUD_SVGS.tbPlay}</button>
        <select id="doom-level-select" style="background-color:#ffffff;border:1px solid #7f9db9;color:#0f172a;font-size:10px;height:20px;padding:0 2px;max-width:136px;">
          ${sectorOptions}
        </select>
        <button id="doom-btn-story" class="doom-tb-btn" title="Station Map &amp; Puzzle Legend (H)" style="${btnCss}display:inline-flex;align-items:center;">${DOM_HUD_SVGS.tbMapPin}</button>
        <button id="doom-btn-map" class="doom-tb-btn" title="Toggle Automap (Tab / M)" style="${btnCss}display:inline-flex;align-items:center;">${DOM_HUD_SVGS.tbRadar}</button>
        <button id="doom-btn-mlook" class="doom-tb-btn" title="Toggle Mouselook (Esc to release)" style="${btnCss}display:none;align-items:center;">${DOM_HUD_SVGS.tbAim(false)}</button>
        <button id="doom-btn-sfx" class="doom-tb-btn" title="Toggle Retro Synth SFX" style="${btnCss}display:inline-flex;align-items:center;">${DOM_HUD_SVGS.tbSound(true)}</button>
        <button id="doom-btn-src" class="doom-tb-btn" title="Inspect HR-Lang Engine Source" style="${btnCss}display:inline-flex;align-items:center;">${DOM_HUD_SVGS.tbCode}</button>
        <span style="flex:1;min-width:0;"></span>
        <span id="doom-wasm-badge" style="font-family:DejaVu Sans Mono,monospace;font-size:9px;color:#92400e;font-weight:bold;letter-spacing:0.4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;">MARINE</span>
      </div>

      <!-- 2.5D Raycaster Viewport (HUD overlays anchored strictly to aspect-locked 5:3 canvas frame) -->
      <div id="doom-stage" style="position:relative;flex:1 1 auto;min-height:0;display:flex;align-items:center;justify-content:center;background-color:#070a0f;margin:4px 6px 0 6px;border-top:2px solid #0d1117;border-left:2px solid #0d1117;border-right:2px solid #525d6e;border-bottom:1px solid #0d1117;overflow:hidden;cursor:crosshair;touch-action:none;">
        <div id="doom-viewport" style="position:relative;aspect-ratio:320/192;max-width:100%;max-height:100%;height:100%;margin:auto;overflow:hidden;display:flex;align-items:center;justify-content:center;">
          <canvas id="doom-canvas" width="${DOOM_FB_WIDTH}" height="${DOOM_FB_HEIGHT}" style="width:100%;height:100%;display:block;image-rendering:pixelated;touch-action:none;"></canvas>
          <canvas id="doom-minimap" width="112" height="112" style="display:none;position:absolute;top:6px;right:6px;width:112px;height:112px;border:1px solid #38bdf8;background-color:#060910;image-rendering:pixelated;pointer-events:none;"></canvas>
          <div id="doom-msg-banner" style="display:none;position:absolute;top:6px;left:6px;max-width:calc(100% - 130px);background-color:${bannerBg};color:#fde047;border:1px solid #ca8a04;padding:2px 7px;font-family:DejaVu Sans Mono,monospace;font-size:9.5px;line-height:1.25;font-weight:bold;pointer-events:none;white-space:normal;"></div>
          <div id="doom-obj-strip" style="display:inline-flex;visibility:hidden;align-items:center;position:absolute;bottom:5px;left:6px;background-color:${objBg};color:#cbd5e1;border-left:2px solid #38bdf8;padding:2px 6px;font-family:DejaVu Sans Mono,monospace;font-size:8.5px;pointer-events:none;white-space:nowrap;max-width:calc(100% - 12px);overflow:hidden;text-overflow:ellipsis;">${renderDomObjectiveSvgStripHtml(0, 0, 0, 1)}</div>
        </div>
        <div id="doom-overlay" style="display:none;position:absolute;inset:0;z-index:12;background-color:${overlayBg};color:#ffffff;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:10px 14px;text-align:center;cursor:default;overflow-y:auto;box-sizing:border-box;"></div>
      </div>

      <!-- Portrait / Mobile Dual-Thumb Touch Deck (>= 44x44 px touch targets + Strafe L/R) -->
      <div id="doom-touch-deck" style="display:none;flex:0 0 auto;margin:3px 6px;padding:14px 14px;background-color:#0f172a;border:1px solid #334155;align-items:center;justify-content:space-between;gap:12px;box-sizing:border-box;">
        <div style="display:grid;grid-template-columns:repeat(3,54px);grid-template-rows:repeat(2,48px);gap:6px;">
          <button class="doom-pad-btn" data-bit="${DoomInputBit.StrafeLeft}" title="Strafe Left" style="${deckBtnCss}font-size:10px;">SL</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Forward}" title="Forward" style="${deckBtnCss}">&#9650;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.StrafeRight}" title="Strafe Right" style="${deckBtnCss}font-size:10px;">SR</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnLeft}" title="Turn Left" style="${deckBtnCss}">&#9664;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Back}" title="Back" style="${deckBtnCss}">&#9660;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnRight}" title="Turn Right" style="${deckBtnCss}">&#9654;</button>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px;align-items:stretch;min-width:108px;">
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Fire}" style="${deckBtnCss}min-height:56px;background-color:#7f1d1d;border-top-color:#ef4444;border-left-color:#ef4444;color:#fef2f2;font-size:13px;letter-spacing:1px;">FIRE</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Use}" style="${deckBtnCss}min-height:44px;background-color:#1e3a8a;border-top-color:#3b82f6;border-left-color:#3b82f6;color:#eff6ff;font-size:11px;">USE</button>
        </div>
      </div>

      <!-- Gritty Late-90s Riveted Gunmetal FPS Status Bar -->
      <div id="doom-hud-bar" style="flex:0 0 auto;min-height:44px;margin:0 6px 2px 6px;background-color:#262c35;border-top:2px solid #525d6e;border-left:2px solid #475262;border-right:2px solid #0d1117;border-bottom:2px solid #0d1117;padding:3px 7px;display:flex;flex-wrap:nowrap;align-items:center;justify-content:space-between;gap:4px;box-sizing:border-box;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;">
        <div class="doom-hud-cell" style="min-width:48px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-ammo" style="font-size:14px;font-weight:bold;color:#fbbf24;line-height:1.1;">60</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">AMMO</div>
        </div>
        <div class="doom-hud-cell" style="min-width:52px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-hp" style="font-size:14px;font-weight:bold;color:#4ade80;line-height:1.1;">100%</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">HEALTH</div>
        </div>
        <div id="doom-hud-face" style="width:${DOOM_FACE_WIDTH}px;height:${DOOM_FACE_HEIGHT}px;flex-shrink:0;justify-self:center;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #525d6e;border-bottom:1px solid #525d6e;">
          <canvas id="doom-hud-face-cv" width="${DOOM_FACE_WIDTH}" height="${DOOM_FACE_HEIGHT}" style="width:${DOOM_FACE_WIDTH}px;height:${DOOM_FACE_HEIGHT}px;display:block;image-rendering:pixelated;"></canvas>
        </div>
        <div class="doom-hud-cell" style="min-width:48px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-armor" style="font-size:14px;font-weight:bold;color:#38bdf8;line-height:1.1;">25%</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">ARMOR</div>
        </div>
        <div id="doom-hud-weaps" style="display:flex;gap:2px;flex-shrink:0;justify-content:center;">
          <button class="doom-weap-btn" data-weap="1" title="1: Cobalt Pistol" style="background-color:#1f2630;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:8.5px;font-weight:bold;height:24px;padding:1px 4px;cursor:pointer;box-sizing:border-box;display:inline-flex;align-items:center;gap:2px;"><span>1</span>${DOM_HUD_SVGS.weap(1, true)}</button>
          <button class="doom-weap-btn" data-weap="2" title="2: Pump Shotgun" style="background-color:#1f2630;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:8.5px;font-weight:bold;height:24px;padding:1px 4px;cursor:pointer;box-sizing:border-box;display:inline-flex;align-items:center;gap:2px;"><span>2</span>${DOM_HUD_SVGS.weap(2, false)}</button>
          <button class="doom-weap-btn" data-weap="3" title="3: Plasma Rifle" style="background-color:#1f2630;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:8.5px;font-weight:bold;height:24px;padding:1px 4px;cursor:pointer;box-sizing:border-box;display:inline-flex;align-items:center;gap:2px;"><span>3</span>${DOM_HUD_SVGS.weap(3, false)}</button>
        </div>
        <div class="doom-hud-cell" style="min-width:52px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 3px 1px 3px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-key" style="line-height:1.2;">${renderDomKeyBadgesHtml(0)}</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">ACCESS</div>
        </div>
        <div class="doom-hud-cell" style="min-width:48px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-kills" style="font-size:11px;font-weight:bold;color:#f87171;line-height:1.25;">0/8</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">KILLS</div>
        </div>
        <div class="doom-hud-cell" style="min-width:52px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-score" style="font-size:11px;font-weight:bold;color:#e2e8f0;line-height:1.25;">0</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">SCORE</div>
        </div>
      </div>

      <!-- Desktop Key Hint & Compact Control Strip -->
      <div id="doom-bottom-strip" style="flex:0 0 24px;background-color:#ece9d8;border-top:1px solid #aca899;padding:1px 6px;display:flex;align-items:center;justify-content:space-between;gap:5px;font-size:8.5px;color:#334155;box-sizing:border-box;overflow:hidden;">
        <div id="doom-desktop-pads" style="display:flex;align-items:center;gap:2px;flex-shrink:0;">
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.StrafeLeft}" title="Strafe Left [A]" style="${padBtnCss}">A</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.Forward}" title="Forward [W]" style="${padBtnCss}">&#9650;</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.Back}" title="Back [S]" style="${padBtnCss}">&#9660;</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.StrafeRight}" title="Strafe Right [D]" style="${padBtnCss}">D</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.TurnLeft}" title="Turn Left [←]" style="${padBtnCss}">&#8634;</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.TurnRight}" title="Turn Right [→]" style="${padBtnCss}">&#8635;</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.Fire}" style="${padBtnCss}color:#b91c1c;">FIRE</button>
          <button class="doom-pad-btn doom-pad-desk" data-bit="${DoomInputBit.Use}" style="${padBtnCss}color:#003c74;">USE</button>
        </div>
        <span id="doom-key-hint" style="white-space:nowrap;flex:1;text-align:center;min-width:0;overflow:hidden;text-overflow:ellipsis;">WASD &#8226; &#8592;/&#8594;/Drag &#8226; Space &#8226; E</span>
        <span id="doom-hud-fps" style="min-width:44px;margin-right:10px;flex-shrink:0;text-align:right;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;">30 FPS</span>
      </div>
    </div>
  `;
}
