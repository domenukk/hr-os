/**
 * HR-DOOM — Thin Cobalt Web Shell Host for the Native HR-Lang Raycasting Engine
 * =============================================================================
 * 100% of game state, trig LUT, DDA raycasting, procedural 16x16 wall texturing,
 * sliding & keycard-locked doors, Z-buffered billboards, 3 weapons, explosive
 * barrels, projectile combat, line-of-sight enemy AI, and 3 playable sectors
 * (`E1M1`, `E1M2`, `E1M3`) run inside real WebAssembly compiled from
 * `boot/src/apps/doom_engine.hr` + `boot/src/apps/doom_renderer.hr` via
 * `hr_frontend.wasm`.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WindowManagerInterface,
  escapeHtml,
  getHostGlobals,
} from '../core/types';
import { applySolidSurface, solidifyDomSurfaces } from '../core/surface';
import { AUDIO_ENGINE } from '../core/audio';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';
import { SVG_ICONS } from '../ui/icons';
import { openFileInEditor } from './editor';

const EMBEDDED_DOOM_ENGINE_WASM_B64 = '__HROS_DOOM_ENGINE_WASM_B64__';
const EMBEDDED_DOOM_ENGINE_HR_SRC_B64 = '__HROS_DOOM_ENGINE_HR_SRC_B64__';

function decodeEmbeddedDoomSource(): string {
  const bytes = decodeBase64WasmBytes(EMBEDDED_DOOM_ENGINE_HR_SRC_B64);
  if (bytes.byteLength === 0) return '';
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('utf-8').decode(bytes);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

const DOOM_FB_WIDTH = 160;
const DOOM_FB_HEIGHT = 96;
const DOOM_MAP_SIZE = 16;
const DOOM_MAX_ENEMIES = 16;
const DOOM_MAX_ITEMS = 16;
const DOOM_MAX_PROJ = 8;

const MEM_MAP_BASE = 6144;
const MEM_DOOR_BASE = 7168;
const MEM_STATE_BASE = 8192;
const MEM_ENEMIES_BASE = 9216;
const MEM_ITEMS_BASE = 10240;
const MEM_PROJ_BASE = 11264;
const MEM_FB_BASE = 16384;

const DOOM_TICK_INTERVAL_MS = 33;
const MOUSE_TURN_SENSITIVITY_Q4 = 9;
const DRAG_CLICK_THRESHOLD_PX = 5;

enum DoomStateOffset {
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
  MsgId = 96,
}

export enum DoomGameMode {
  Title = 0,
  Playing = 1,
  LevelClear = 2,
  Victory = 3,
  Dead = 4,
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

enum DoomSfxBit {
  Pistol = 1,
  Shotgun = 2,
  Plasma = 4,
  Hit = 8,
  EnemyDie = 16,
  Hurt = 32,
  Pickup = 64,
  Door = 128,
  Boom = 256,
  Exit = 512,
  Locked = 1024,
}

const DOOM_SECTOR_LABELS: readonly string[] = [
  'E1M1: Cobalt Hangar',
  'E1M2: Toxic Reactor',
  'E1M3: Cyber Sanctum',
];

const DOOM_MESSAGES: Readonly<Record<number, string>> = {
  1: '+ Picked up Medkit (+HP)',
  2: '+ Picked up Shotgun Shells',
  3: '+ Picked up Plasma Cells',
  4: '+ Picked up Combat Armor',
  5: '★ Acquired BLUE KEYCARD!',
  6: '★ Acquired PUMP SHOTGUN [2]!',
  7: '★ Acquired PLASMA RIFLE [3]!',
  8: '🔒 Locked — Requires BLUE KEYCARD',
  9: '▸ Blast door opening...',
  10: '💥 KABOOM! Explosive barrel detonated!',
  11: '✓ SECTOR CLEAR! Portal activated!',
  12: '⚠ Out of ammo — Switched to Pistol [1]',
};

interface DoomWasmExports {
  readonly memory: WebAssembly.Memory;
  readonly doom_init: (levelIdx: number) => number;
  readonly doom_next_level: () => number;
  readonly doom_tick: (inputMask: number, turnDelta: number) => number;
  readonly doom_render: () => number;
  readonly doom_clear_sfx: () => number;
  readonly doom_get_state: (offset: number) => number;
  readonly doom_get_fb_ptr: () => number;
  readonly doom_get_fb_width: () => number;
  readonly doom_get_fb_height: () => number;
}

export interface DoomSnapshot {
  readonly wasmBytes: number;
  readonly px: number;
  readonly py: number;
  readonly tileX: number;
  readonly tileY: number;
  readonly angle: number;
  readonly hp: number;
  readonly armor: number;
  readonly ammo: number;
  readonly weapon: number;
  readonly weaponsOwned: number;
  readonly keys: number;
  readonly kills: number;
  readonly totalEnemies: number;
  readonly level: number;
  readonly mode: DoomGameMode;
  readonly ticks: number;
  readonly score: number;
  readonly msgId: number;
  readonly minimapOpen: boolean;
}

function decodeBase64WasmBytes(b64: string): Uint8Array {
  if (!b64 || b64.startsWith('__HROS_')) {
    return new Uint8Array(0);
  }
  const nodeBuf = getHostGlobals().Buffer;
  if (typeof nodeBuf !== 'undefined') {
    return new Uint8Array(nodeBuf.from(b64, 'base64'));
  }
  if (typeof atob === 'function') {
    const raw = atob(b64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      out[i] = raw.charCodeAt(i) & 0xff;
    }
    return out;
  }
  return new Uint8Array(0);
}

function instantiateDoomWasm(): { readonly exports: DoomWasmExports; readonly byteLength: number } {
  const bytes = decodeBase64WasmBytes(EMBEDDED_DOOM_ENGINE_WASM_B64);
  if (bytes.byteLength < 8) {
    throw new Error('HR-DOOM WebAssembly engine binary missing (run boot/web_shell/build.py)');
  }
  const mod = new WebAssembly.Module(bytes.buffer as ArrayBuffer);
  const imports: WebAssembly.Imports = {};
  for (const imp of WebAssembly.Module.imports(mod)) {
    const ns = (imports[imp.module] as Record<string, WebAssembly.ImportValue>) || {};
    ns[imp.name] = () => 0;
    imports[imp.module] = ns;
  }
  const inst = new WebAssembly.Instance(mod, imports);
  return { exports: inst.exports as unknown as DoomWasmExports, byteLength: bytes.byteLength };
}

function playDoomSfxMask(mask: number): void {
  if (mask === 0) return;
  try {
    if (mask & DoomSfxBit.Boom) AUDIO_ENGINE.playTone(72, 220, 220);
    else if (mask & DoomSfxBit.Shotgun) AUDIO_ENGINE.playTone(115, 130, 190);
    else if (mask & DoomSfxBit.Plasma) AUDIO_ENGINE.playTone(620, 80, 130);
    else if (mask & DoomSfxBit.Pistol) AUDIO_ENGINE.playTone(210, 75, 145);
    if (mask & DoomSfxBit.EnemyDie) AUDIO_ENGINE.playTone(145, 160, 145);
    else if (mask & DoomSfxBit.Hit) AUDIO_ENGINE.playTone(440, 45, 96);
    if (mask & DoomSfxBit.Hurt) AUDIO_ENGINE.playTone(95, 140, 175);
    if (mask & DoomSfxBit.Pickup) AUDIO_ENGINE.playTone(740, 90, 112);
    if (mask & DoomSfxBit.Door) AUDIO_ENGINE.playTone(165, 170, 112);
    if (mask & DoomSfxBit.Locked) AUDIO_ENGINE.playTone(130, 110, 130);
    if (mask & DoomSfxBit.Exit) AUDIO_ENGINE.playTone(880, 240, 160);
  } catch (err) {
    console.warn('[HR-DOOM] SFX playback skipped:', err);
  }
}

function renderMarineFaceSvg(hp: number, painT: number, muzzleT: number, mode: DoomGameMode): string {
  const skin = mode === DoomGameMode.Dead ? '#94a3b8' : painT > 0 ? '#fca5a5' : '#f1c27d';
  const eyes =
    mode === DoomGameMode.Dead
      ? `<line x1="9" y1="10" x2="13" y2="14" stroke="#1e293b" stroke-width="1.6"/><line x1="13" y1="10" x2="9" y2="14" stroke="#1e293b" stroke-width="1.6"/><line x1="19" y1="10" x2="23" y2="14" stroke="#1e293b" stroke-width="1.6"/><line x1="23" y1="10" x2="19" y2="14" stroke="#1e293b" stroke-width="1.6"/>`
      : mode === DoomGameMode.Victory
      ? `<rect x="8" y="10" width="6" height="4" fill="#0f172a"/><rect x="18" y="10" width="6" height="4" fill="#0f172a"/><line x1="14" y1="12" x2="18" y2="12" stroke="#0f172a" stroke-width="1.4"/>`
      : `<rect x="10" y="11" width="3" height="3" fill="${muzzleT > 0 ? '#dc2626' : '#0f172a'}"/><rect x="19" y="11" width="3" height="3" fill="${muzzleT > 0 ? '#dc2626' : '#0f172a'}"/>`;
  const mouth =
    mode === DoomGameMode.Dead
      ? `<rect x="12" y="20" width="8" height="3" fill="#334155"/>`
      : painT > 0
      ? `<ellipse cx="16" cy="21" rx="4" ry="2.5" fill="#7f1d1d"/>`
      : muzzleT > 0
      ? `<path d="M11 20h10v3H11z" fill="#ffffff" stroke="#0f172a" stroke-width="1"/>`
      : hp >= 50
      ? `<path d="M12 21Q16 23 20 21" fill="none" stroke="#7c2d12" stroke-width="1.6"/>`
      : `<path d="M12 22Q16 19 20 22" fill="none" stroke="#7f1d1d" stroke-width="1.6"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 28" width="32" height="28" style="display:block;"><rect width="32" height="28" fill="#1e293b" stroke="#7f9db9" stroke-width="1"/><rect x="6" y="4" width="20" height="22" rx="4" fill="${skin}" stroke="#334155" stroke-width="1"/><path d="M6 9Q16 2 26 9v-3Q16 0 6 6z" fill="#334155"/>${eyes}${mouth}</svg>`;
}

function computeMinimapDigest(
  mem32: Int32Array,
  pxQ6: number,
  pyQ6: number,
  angQ5: number,
  level: number,
  kills: number
): number {
  let h = (level * 31 + kills * 131 + pxQ6 * 977 + pyQ6 * 1999 + angQ5 * 3571) | 0;
  for (let i = 0; i < DOOM_MAX_ITEMS; i++) {
    const act = mem32[(MEM_ITEMS_BASE + i * 24) >> 2];
    if (act) h = (Math.imul(h, 31) + i + 1) | 0;
  }
  for (let i = 0; i < DOOM_MAX_ENEMIES; i++) {
    const base = (MEM_ENEMIES_BASE + i * 40) >> 2;
    if (!mem32[base]) continue;
    const st = mem32[base + 6];
    if (st === 5) continue;
    h = (Math.imul(h, 31) + ((mem32[base + 2] >> 6) ^ (mem32[base + 3] >> 6) ^ st)) | 0;
  }
  for (let i = 0; i < DOOM_MAX_PROJ; i++) {
    const base = (MEM_PROJ_BASE + i * 32) >> 2;
    if (!mem32[base]) continue;
    h = (Math.imul(h, 31) + ((mem32[base + 2] >> 6) ^ (mem32[base + 3] >> 6))) | 0;
  }
  for (let idx = 0; idx < DOOM_MAP_SIZE * DOOM_MAP_SIZE; idx++) {
    const tile = mem32[(MEM_MAP_BASE >> 2) + idx];
    if (tile === 4 || tile === 6) {
      const openBit = (mem32[(MEM_DOOR_BASE >> 2) + idx] & 511) >= 200 ? 1 : 0;
      h = (Math.imul(h, 31) + (idx << 1) + openBit) | 0;
    }
  }
  return h;
}

function renderMinimapFromWasm(ctx: CanvasRenderingContext2D, mem32: Int32Array): void {
  const cell = 7;
  ctx.fillStyle = '#090d16';
  ctx.fillRect(0, 0, DOOM_MAP_SIZE * cell, DOOM_MAP_SIZE * cell);
  for (let y = 0; y < DOOM_MAP_SIZE; y++) {
    for (let x = 0; x < DOOM_MAP_SIZE; x++) {
      const tile = mem32[(MEM_MAP_BASE + ((y * DOOM_MAP_SIZE + x) << 2)) >> 2];
      if (tile === 0) continue;
      if (tile === 4 || tile === 6) {
        const openQ8 = mem32[(MEM_DOOR_BASE + ((y * DOOM_MAP_SIZE + x) << 2)) >> 2] & 511;
        if (openQ8 >= 200) continue;
        ctx.fillStyle = tile === 6 ? '#3b82f6' : '#facc15';
      } else if (tile === 5) {
        ctx.fillStyle = '#22c55e';
      } else if (tile === 2) {
        ctx.fillStyle = '#b91c1c';
      } else if (tile === 3) {
        ctx.fillStyle = '#15803d';
      } else if (tile === 7) {
        ctx.fillStyle = '#d97706';
      } else {
        ctx.fillStyle = '#64748b';
      }
      ctx.fillRect(x * cell, y * cell, cell - 1, cell - 1);
    }
  }
  for (let i = 0; i < DOOM_MAX_ITEMS; i++) {
    if (!mem32[(MEM_ITEMS_BASE + i * 24) >> 2]) continue;
    const kind = mem32[(MEM_ITEMS_BASE + i * 24 + 4) >> 2];
    const ix = (mem32[(MEM_ITEMS_BASE + i * 24 + 8) >> 2] * cell) / 1024;
    const iy = (mem32[(MEM_ITEMS_BASE + i * 24 + 12) >> 2] * cell) / 1024;
    ctx.fillStyle = kind === 5 ? '#38bdf8' : '#fde047';
    ctx.fillRect(ix - 1, iy - 1, 3, 3);
  }
  for (let i = 0; i < DOOM_MAX_ENEMIES; i++) {
    if (!mem32[(MEM_ENEMIES_BASE + i * 40) >> 2]) continue;
    const st = mem32[(MEM_ENEMIES_BASE + i * 40 + 24) >> 2];
    if (st === 5) continue;
    const kind = mem32[(MEM_ENEMIES_BASE + i * 40 + 4) >> 2];
    const ex = (mem32[(MEM_ENEMIES_BASE + i * 40 + 8) >> 2] * cell) / 1024;
    const ey = (mem32[(MEM_ENEMIES_BASE + i * 40 + 12) >> 2] * cell) / 1024;
    ctx.fillStyle = kind === 4 ? '#f97316' : '#ef4444';
    ctx.fillRect(ex - 2, ey - 2, 4, 4);
  }
  for (let i = 0; i < DOOM_MAX_PROJ; i++) {
    if (!mem32[(MEM_PROJ_BASE + i * 32) >> 2]) continue;
    const px = (mem32[(MEM_PROJ_BASE + i * 32 + 8) >> 2] * cell) / 1024;
    const py = (mem32[(MEM_PROJ_BASE + i * 32 + 12) >> 2] * cell) / 1024;
    ctx.fillStyle = '#ffffff';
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
    'background-color:#f4f2e8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;color:#0f172a;font-size:10px;font-weight:bold;height:20px;line-height:17px;padding:0 7px;white-space:nowrap;box-sizing:border-box;cursor:pointer;';
  const padBtnCss =
    'background-color:#f4f2e8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;color:#0f172a;font-size:9px;font-weight:bold;height:18px;line-height:15px;padding:0 5px;white-space:nowrap;flex-shrink:0;box-sizing:border-box;cursor:pointer;';
  return `
    <div id="doom-root" style="width:100%;height:100%;display:flex;flex-direction:column;background-color:#ece9d8;color:#0f172a;font-family:DejaVu Sans,sans-serif;box-sizing:border-box;user-select:none;overflow:hidden;">
      <!-- Cobalt Classic Toolbar -->
      <div style="flex:0 0 26px;background-color:#ece9d8;border-bottom:1px solid #aca899;padding:2px 6px;display:flex;align-items:center;gap:4px;box-sizing:border-box;">
        <button id="doom-btn-new" style="${btnCss}">New</button>
        <select id="doom-level-select" style="background-color:#ffffff;border:1px solid #7f9db9;color:#0f172a;font-size:10px;height:20px;padding:0 3px;">
          <option value="0">E1M1: Cobalt Hangar</option>
          <option value="1">E1M2: Toxic Reactor</option>
          <option value="2">E1M3: Cyber Sanctum</option>
        </select>
        <button id="doom-btn-map" title="Toggle 1:1 SSoT Automap (Tab)" style="${btnCss}">Map [Tab]</button>
        <button id="doom-btn-sfx" title="Toggle Retro Synth SFX" style="${btnCss}">SFX: ON</button>
        <button id="doom-btn-src" title="Inspect HR-Lang Engine Source in HR-Code 6.0" style="${btnCss}color:#003c74;">.hr Source</button>
        <span style="flex:1;"></span>
        <span id="doom-wasm-badge" style="font-family:DejaVu Sans Mono,monospace;font-size:9.5px;color:#15803d;font-weight:bold;font-variant-numeric:tabular-nums;">HR-WASM</span>
      </div>

      <!-- 2.5D Raycaster Viewport -->
      <div id="doom-stage" style="position:relative;flex:1 1 auto;min-height:0;background-color:#0f172a;margin:4px 6px 2px 6px;border-top:2px solid #7f9db9;border-left:2px solid #7f9db9;border-right:2px solid #ffffff;border-bottom:2px solid #ffffff;overflow:hidden;cursor:crosshair;">
        <canvas id="doom-canvas" width="${DOOM_FB_WIDTH}" height="${DOOM_FB_HEIGHT}" style="width:100%;height:100%;display:block;image-rendering:pixelated;"></canvas>
        <canvas id="doom-minimap" width="112" height="112" style="display:none;position:absolute;top:6px;right:6px;width:112px;height:112px;border:1px solid #38bdf8;background-color:#090d16;image-rendering:pixelated;pointer-events:none;"></canvas>
        <div id="doom-msg-banner" style="display:none;position:absolute;top:6px;left:6px;background-color:#0f172a;color:#fde047;border:1px solid #ca8a04;padding:2px 7px;font-family:DejaVu Sans Mono,monospace;font-size:10px;font-weight:bold;pointer-events:none;"></div>
        <div id="doom-overlay" style="display:none;position:absolute;inset:0;background-color:#0f172a;color:#ffffff;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:16px;text-align:center;">
          <div id="doom-ov-title" style="font-size:20px;font-weight:bold;color:#facc15;letter-spacing:1px;">SECTOR CLEAR</div>
          <div id="doom-ov-sub" style="font-size:11px;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;"></div>
          <button id="doom-ov-action" style="background-color:#e3efff;border-top:2px solid #ffffff;border-left:2px solid #ffffff;border-right:2px solid #003c74;border-bottom:2px solid #003c74;color:#003c74;font-size:11px;font-weight:bold;padding:4px 16px;cursor:pointer;">Continue</button>
        </div>
      </div>

      <!-- Classic Doom Bottom HUD Status Bar (tabular-nums, fixed widths) -->
      <div style="flex:0 0 42px;margin:2px 6px;background-color:#d4d0c8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;padding:3px 6px;display:flex;align-items:center;justify-content:space-between;gap:6px;box-sizing:border-box;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;">
        <div style="width:52px;text-align:center;background-color:#ffffff;border:1px solid #7f9db9;padding:1px 2px;">
          <div id="doom-hud-ammo" style="font-size:14px;font-weight:bold;color:#b45309;line-height:1.1;">60</div>
          <div style="font-size:7.5px;color:#475569;font-family:DejaVu Sans,sans-serif;font-weight:bold;">AMMO</div>
        </div>
        <div style="width:54px;text-align:center;background-color:#ffffff;border:1px solid #7f9db9;padding:1px 2px;">
          <div id="doom-hud-hp" style="font-size:14px;font-weight:bold;color:#b91c1c;line-height:1.1;">100%</div>
          <div style="font-size:7.5px;color:#475569;font-family:DejaVu Sans,sans-serif;font-weight:bold;">HEALTH</div>
        </div>
        <div id="doom-hud-face" style="width:32px;height:28px;flex-shrink:0;"></div>
        <div style="width:52px;text-align:center;background-color:#ffffff;border:1px solid #7f9db9;padding:1px 2px;">
          <div id="doom-hud-armor" style="font-size:14px;font-weight:bold;color:#15803d;line-height:1.1;">25%</div>
          <div style="font-size:7.5px;color:#475569;font-family:DejaVu Sans,sans-serif;font-weight:bold;">ARMOR</div>
        </div>
        <div style="display:flex;gap:2px;">
          <button class="doom-weap-btn" data-weap="1" style="${btnCss}padding:2px 5px;font-size:9px;">1:PST</button>
          <button class="doom-weap-btn" data-weap="2" style="${btnCss}padding:2px 5px;font-size:9px;">2:SHG</button>
          <button class="doom-weap-btn" data-weap="3" style="${btnCss}padding:2px 5px;font-size:9px;">3:PLS</button>
        </div>
        <div style="width:42px;text-align:center;background-color:#ffffff;border:1px solid #7f9db9;padding:1px 2px;">
          <div id="doom-hud-key" style="font-size:9px;font-weight:bold;color:#64748b;line-height:1.4;">--</div>
          <div style="font-size:7.5px;color:#475569;font-family:DejaVu Sans,sans-serif;font-weight:bold;">KEY</div>
        </div>
        <div style="width:54px;text-align:center;background-color:#ffffff;border:1px solid #7f9db9;padding:1px 2px;">
          <div id="doom-hud-kills" style="font-size:11px;font-weight:bold;color:#003c74;line-height:1.25;">0/7</div>
          <div style="font-size:7.5px;color:#475569;font-family:DejaVu Sans,sans-serif;font-weight:bold;">KILLS</div>
        </div>
        <div style="width:58px;text-align:center;background-color:#ffffff;border:1px solid #7f9db9;padding:1px 2px;">
          <div id="doom-hud-score" style="font-size:11px;font-weight:bold;color:#0f172a;line-height:1.25;">0</div>
          <div style="font-size:7.5px;color:#475569;font-family:DejaVu Sans,sans-serif;font-weight:bold;">SCORE</div>
        </div>
      </div>

      <!-- Touch Controls & Key Hint Strip -->
      <div style="flex:0 0 24px;background-color:#ece9d8;border-top:1px solid #aca899;padding:1px 6px;display:flex;align-items:center;justify-content:space-between;gap:5px;font-size:8.5px;color:#334155;box-sizing:border-box;overflow:hidden;">
        <div style="display:flex;align-items:center;gap:2px;flex-shrink:0;">
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnLeft}" style="${padBtnCss}">&#9664;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Forward}" style="${padBtnCss}">&#9650;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Back}" style="${padBtnCss}">&#9660;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnRight}" style="${padBtnCss}">&#9654;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Fire}" style="${padBtnCss}color:#b91c1c;">FIRE</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Use}" style="${padBtnCss}color:#003c74;">USE [E]</button>
        </div>
        <span style="white-space:nowrap;flex:1;text-align:center;min-width:0;overflow:hidden;text-overflow:ellipsis;">WASD: Move &#8226; Drag: Turn &#8226; Space: Fire &#8226; E: Use &#8226; 1-3: Weap</span>
        <span id="doom-hud-fps" style="min-width:42px;margin-right:12px;flex-shrink:0;text-align:right;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;">30 FPS</span>
      </div>
    </div>
  `;
}

export function bindDoomControls(body: HTMLElement, wm?: WindowManagerInterface): void {
  if (BOUND_DOM_ELEMENTS.has(body)) return;
  BOUND_DOM_ELEMENTS.add(body);

  const canvas = body.querySelector('#doom-canvas') as HTMLCanvasElement | null;
  const minimap = body.querySelector('#doom-minimap') as HTMLCanvasElement | null;
  const stage = body.querySelector('#doom-stage') as HTMLElement | null;
  const msgEl = body.querySelector('#doom-msg-banner') as HTMLElement | null;
  const overlay = body.querySelector('#doom-overlay') as HTMLElement | null;
  const ovTitle = body.querySelector('#doom-ov-title') as HTMLElement | null;
  const ovSub = body.querySelector('#doom-ov-sub') as HTMLElement | null;
  const ovAction = body.querySelector('#doom-ov-action') as HTMLButtonElement | null;
  const levelSel = body.querySelector('#doom-level-select') as HTMLSelectElement | null;
  const newBtn = body.querySelector('#doom-btn-new') as HTMLElement | null;
  const mapBtn = body.querySelector('#doom-btn-map') as HTMLElement | null;
  const sfxBtn = body.querySelector('#doom-btn-sfx') as HTMLElement | null;
  const srcBtn = body.querySelector('#doom-btn-src') as HTMLElement | null;
  const badgeEl = body.querySelector('#doom-wasm-badge') as HTMLElement | null;
  const ammoEl = body.querySelector('#doom-hud-ammo') as HTMLElement | null;
  const hpEl = body.querySelector('#doom-hud-hp') as HTMLElement | null;
  const faceEl = body.querySelector('#doom-hud-face') as HTMLElement | null;
  const armorEl = body.querySelector('#doom-hud-armor') as HTMLElement | null;
  const keyEl = body.querySelector('#doom-hud-key') as HTMLElement | null;
  const killsEl = body.querySelector('#doom-hud-kills') as HTMLElement | null;
  const scoreEl = body.querySelector('#doom-hud-score') as HTMLElement | null;
  const fpsEl = body.querySelector('#doom-hud-fps') as HTMLElement | null;

  let engine: { readonly exports: DoomWasmExports; readonly byteLength: number };
  try {
    engine = instantiateDoomWasm();
  } catch (err) {
    if (stage) {
      stage.innerHTML = `<div style="padding:16px;color:#fecaca;font-family:monospace;font-size:11px;">[HR-DOOM ERROR] ${escapeHtml(String(err))}</div>`;
    }
    return;
  }

  const dex = engine.exports;
  if (badgeEl) {
    badgeEl.textContent = `HR-WASM ${(engine.byteLength / 1024).toFixed(1)} KB`;
  }

  const ctx2d = canvas?.getContext('2d') || null;
  const miniCtx = minimap?.getContext('2d') || null;
  const imgData = ctx2d ? ctx2d.createImageData(DOOM_FB_WIDTH, DOOM_FB_HEIGHT) : null;

  let heldMask = 0;
  let pulseMask = 0;
  let pendingTurnQ4 = 0;
  let dragging = false;
  let movedPx = 0;
  let lastClientX = 0;
  let minimapOpen = true;
  let sfxEnabled = true;
  let lastFaceKey = '';
  let lastOverlayMode: DoomGameMode = DoomGameMode.Playing;
  let lastAmmo = Number.NaN;
  let lastHp = Number.NaN;
  let lastArmor = Number.NaN;
  let lastHasBlue: boolean | null = null;
  let lastKillsKey = '';
  let lastScore = Number.NaN;
  let lastWeapon = Number.NaN;
  let lastWeaponsOwned = Number.NaN;
  let lastMsgId = Number.NaN;
  let lastMinimapDigest = Number.NaN;
  let framesInSec = 0;
  let fpsWindowStart = Date.now();
  let lastFps = 30;

  if (minimap) minimap.style.display = 'block';

  const weapBtns: Array<{ readonly el: HTMLElement; readonly id: number }> = [];
  body.querySelectorAll('.doom-weap-btn').forEach(btn => {
    const el = btn as HTMLElement;
    const id = parseInt(el.getAttribute('data-weap') || '1', 10);
    weapBtns.push({ el, id });
  });

  let cachedMemBuf: ArrayBuffer | null = null;
  let cachedMem32 = new Int32Array(dex.memory.buffer);
  let cachedFbPtr = -1;
  let cachedFbView: Uint8ClampedArray | null = null;
  const getMem32 = (): Int32Array => {
    const buf = dex.memory.buffer;
    if (buf !== cachedMemBuf) {
      cachedMemBuf = buf;
      cachedMem32 = new Int32Array(buf);
      cachedFbView = null;
      cachedFbPtr = -1;
    }
    return cachedMem32;
  };
  const getFbView = (fbPtr: number): Uint8ClampedArray => {
    const buf = dex.memory.buffer;
    if (buf !== cachedMemBuf || cachedFbPtr !== fbPtr || !cachedFbView) {
      getMem32();
      cachedFbPtr = fbPtr;
      cachedFbView = new Uint8ClampedArray(buf, fbPtr, DOOM_FB_WIDTH * DOOM_FB_HEIGHT * 4);
    }
    return cachedFbView;
  };
  const readSt = (off: DoomStateOffset) => getMem32()[(MEM_STATE_BASE + off) >> 2];

  const getSnapshot = (): DoomSnapshot => {
    const m32 = getMem32();
    const rd = (off: DoomStateOffset) => m32[(MEM_STATE_BASE + off) >> 2];
    const weap = rd(DoomStateOffset.Weapon);
    const ammo =
      weap === 2
        ? rd(DoomStateOffset.AmmoShells)
        : weap === 3
        ? rd(DoomStateOffset.AmmoCells)
        : rd(DoomStateOffset.AmmoPistol);
    const px = rd(DoomStateOffset.Px);
    const py = rd(DoomStateOffset.Py);
    return {
      wasmBytes: engine.byteLength,
      px,
      py,
      tileX: px >> 10,
      tileY: py >> 10,
      angle: rd(DoomStateOffset.Angle),
      hp: rd(DoomStateOffset.Hp),
      armor: rd(DoomStateOffset.Armor),
      ammo,
      weapon: weap,
      weaponsOwned: rd(DoomStateOffset.WeaponsOwned),
      keys: rd(DoomStateOffset.Keys),
      kills: rd(DoomStateOffset.Kills),
      totalEnemies: rd(DoomStateOffset.TotalEnemies),
      level: rd(DoomStateOffset.Level),
      mode: rd(DoomStateOffset.Mode) as DoomGameMode,
      ticks: rd(DoomStateOffset.Ticks),
      score: rd(DoomStateOffset.Score),
      msgId: rd(DoomStateOffset.MsgId),
      minimapOpen,
    };
  };

  const syncHudAndBlit = (): void => {
    if (ctx2d && imgData) {
      const fbPtr = dex.doom_get_fb_ptr() || MEM_FB_BASE;
      imgData.data.set(getFbView(fbPtr));
      ctx2d.putImageData(imgData, 0, 0);
    }
    const m32 = getMem32();
    const snap = getSnapshot();
    if (minimapOpen && miniCtx) {
      const digest = computeMinimapDigest(
        m32,
        snap.px >> 6,
        snap.py >> 6,
        (snap.angle & 4095) >> 5,
        snap.level,
        snap.kills
      );
      if (digest !== lastMinimapDigest) {
        lastMinimapDigest = digest;
        renderMinimapFromWasm(miniCtx, m32);
      }
    }

    const painT = m32[(MEM_STATE_BASE + DoomStateOffset.PainT) >> 2];
    const muzzleT = m32[(MEM_STATE_BASE + DoomStateOffset.MuzzleT) >> 2];
    if (ammoEl && snap.ammo !== lastAmmo) {
      lastAmmo = snap.ammo;
      ammoEl.textContent = String(snap.ammo);
    }
    if (hpEl && snap.hp !== lastHp) {
      lastHp = snap.hp;
      hpEl.textContent = `${snap.hp}%`;
      hpEl.style.color = snap.hp <= 25 ? '#dc2626' : snap.hp <= 55 ? '#b45309' : '#15803d';
    }
    if (armorEl && snap.armor !== lastArmor) {
      lastArmor = snap.armor;
      armorEl.textContent = `${snap.armor}%`;
    }
    if (keyEl) {
      const hasBlue = (snap.keys & 1) !== 0;
      if (hasBlue !== lastHasBlue) {
        lastHasBlue = hasBlue;
        keyEl.textContent = hasBlue ? 'BLUE' : '--';
        keyEl.style.color = hasBlue ? '#0054e3' : '#64748b';
      }
    }
    if (killsEl) {
      const killsKey = `${snap.kills}/${snap.totalEnemies}`;
      if (killsKey !== lastKillsKey) {
        lastKillsKey = killsKey;
        killsEl.textContent = killsKey;
      }
    }
    if (scoreEl && snap.score !== lastScore) {
      lastScore = snap.score;
      scoreEl.textContent = String(snap.score);
    }
    if (levelSel && levelSel.value !== String(snap.level)) {
      levelSel.value = String(snap.level);
    }

    if (snap.weapon !== lastWeapon || snap.weaponsOwned !== lastWeaponsOwned) {
      lastWeapon = snap.weapon;
      lastWeaponsOwned = snap.weaponsOwned;
      for (const { el, id: wId } of weapBtns) {
        const owned = (snap.weaponsOwned & (1 << (wId - 1))) !== 0;
        const active = snap.weapon === wId;
        el.style.opacity = owned ? '1' : '0.45';
        applySolidSurface(el, active ? '#316ac5' : '#f4f2e8');
        el.style.color = active ? '#ffffff' : '#0f172a';
      }
    }

    const faceKey = `${snap.hp >= 50 ? 1 : 0}:${painT > 0 ? 1 : 0}:${muzzleT > 0 ? 1 : 0}:${snap.mode}`;
    if (faceEl && faceKey !== lastFaceKey) {
      lastFaceKey = faceKey;
      faceEl.innerHTML = renderMarineFaceSvg(snap.hp, painT, muzzleT, snap.mode);
    }

    if (msgEl && snap.msgId !== lastMsgId) {
      lastMsgId = snap.msgId;
      const text = DOOM_MESSAGES[snap.msgId];
      if (text) {
        msgEl.textContent = text;
        msgEl.style.display = 'block';
      } else {
        msgEl.style.display = 'none';
      }
    }

    if (overlay && snap.mode !== lastOverlayMode) {
      lastOverlayMode = snap.mode;
      if (snap.mode === DoomGameMode.LevelClear) {
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = `${DOOM_SECTOR_LABELS[snap.level] || 'SECTOR'} CLEAR!`;
          ovTitle.style.color = '#4ade80';
        }
        if (ovSub) ovSub.textContent = `Kills: ${snap.kills}/${snap.totalEnemies} • Score: ${snap.score}`;
        if (ovAction) ovAction.textContent = 'Next Sector →';
      } else if (snap.mode === DoomGameMode.Victory) {
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = 'VICTORY — ALL SECTORS CLEARED!';
          ovTitle.style.color = '#facc15';
        }
        if (ovSub) ovSub.textContent = `Final Score: ${snap.score} • Powered by HR-Lang WASM`;
        if (ovAction) ovAction.textContent = 'Play Again';
      } else if (snap.mode === DoomGameMode.Dead) {
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = 'YOU WERE FRAGGED';
          ovTitle.style.color = '#f87171';
        }
        if (ovSub) ovSub.textContent = `Sector: ${DOOM_SECTOR_LABELS[snap.level] || 'E1M1'} • Score: ${snap.score}`;
        if (ovAction) ovAction.textContent = 'Respawn [R]';
      } else {
        overlay.style.display = 'none';
      }
    }
  };

  const resetInputs = (): void => {
    heldMask = 0;
    pulseMask = 0;
    pendingTurnQ4 = 0;
    dragging = false;
    movedPx = 0;
  };

  const startLevel = (lv: number): void => {
    resetInputs();
    lastMinimapDigest = Number.NaN;
    dex.doom_init(lv);
    dex.doom_render();
    syncHudAndBlit();
  };

  startLevel(0);

  if (newBtn) {
    newBtn.onclick = () => {
      startLevel(parseInt(levelSel?.value || '0', 10) || 0);
      if (typeof newBtn.blur === 'function') newBtn.blur();
    };
  }
  if (levelSel) {
    levelSel.onchange = () => {
      startLevel(parseInt(levelSel.value, 10) || 0);
      if (typeof levelSel.blur === 'function') levelSel.blur();
    };
  }
  if (mapBtn) {
    mapBtn.onclick = () => {
      minimapOpen = !minimapOpen;
      if (minimap) minimap.style.display = minimapOpen ? 'block' : 'none';
      if (minimapOpen) lastMinimapDigest = Number.NaN;
      syncHudAndBlit();
    };
  }
  if (sfxBtn) {
    sfxBtn.onclick = () => {
      sfxEnabled = !sfxEnabled;
      sfxBtn.textContent = sfxEnabled ? 'SFX: ON' : 'SFX: OFF';
    };
  }
  if (srcBtn) {
    srcBtn.onclick = () => {
      const hrPath = '/mnt/exfat/doom_engine.hr';
      let src = EXFAT_SERVICE.readFile(hrPath) || VFS_INSTANCE.readFile(hrPath) || '';
      if (!src || src.length < 256) {
        const embedded = decodeEmbeddedDoomSource();
        if (embedded.length > 0) {
          src = embedded;
          EXFAT_SERVICE.writeFile(hrPath, embedded);
          VFS_INSTANCE.writeFile(hrPath, embedded);
        }
      }
      const targetWm = wm || window.__hros_wm;
      if (targetWm && src) openFileInEditor(targetWm, hrPath, String(src));
    };
  }
  if (ovAction) {
    ovAction.onclick = () => {
      const m = readSt(DoomStateOffset.Mode) as DoomGameMode;
      if (m === DoomGameMode.LevelClear) {
        resetInputs();
        dex.doom_next_level();
        syncHudAndBlit();
      } else {
        startLevel(m === DoomGameMode.Victory ? 0 : readSt(DoomStateOffset.Level));
      }
    };
  }
  body.querySelectorAll('.doom-weap-btn').forEach(btn => {
    (btn as HTMLElement).onclick = () => {
      const wId = parseInt((btn as HTMLElement).getAttribute('data-weap') || '1', 10);
      pulseMask |= wId === 2 ? DoomInputBit.Weapon2 : wId === 3 ? DoomInputBit.Weapon3 : DoomInputBit.Weapon1;
    };
  });
  body.querySelectorAll('.doom-pad-btn').forEach(btn => {
    const el = btn as HTMLElement;
    const bit = parseInt(el.getAttribute('data-bit') || '0', 10);
    el.onmousedown = () => {
      heldMask |= bit;
    };
    const release = () => {
      heldMask &= ~bit;
    };
    el.onmouseup = release;
    el.onmouseleave = release;
  });

  // Left-drag mouse turn + click-to-fire on viewport
  if (canvas) {
    canvas.onmousedown = (ev: MouseEvent) => {
      if (ev.button !== 0) return;
      dragging = true;
      movedPx = 0;
      lastClientX = ev.clientX;
    };
    const onWinMouseMove = (ev: MouseEvent): void => {
      if (!dragging) return;
      const dx = ev.clientX - lastClientX;
      lastClientX = ev.clientX;
      movedPx += Math.abs(dx);
      pendingTurnQ4 += Math.round(dx * MOUSE_TURN_SENSITIVITY_Q4);
    };
    const onWinMouseUp = (): void => {
      if (!dragging) return;
      dragging = false;
      if (movedPx <= DRAG_CLICK_THRESHOLD_PX) {
        pulseMask |= DoomInputBit.Fire;
      }
    };
    window.addEventListener('mousemove', onWinMouseMove);
    window.addEventListener('mouseup', onWinMouseUp);

    const eventToBit = (e: KeyboardEvent): number => {
      switch (e.code) {
        case 'KeyW':
        case 'ArrowUp':
          return DoomInputBit.Forward;
        case 'KeyS':
        case 'ArrowDown':
          return DoomInputBit.Back;
        case 'KeyA':
          return DoomInputBit.StrafeLeft;
        case 'KeyD':
          return DoomInputBit.StrafeRight;
        case 'ArrowLeft':
        case 'KeyQ':
          return DoomInputBit.TurnLeft;
        case 'ArrowRight':
        case 'KeyZ':
          return DoomInputBit.TurnRight;
        case 'Space':
        case 'KeyF':
        case 'ControlLeft':
        case 'ControlRight':
          return DoomInputBit.Fire;
        case 'KeyE':
          return DoomInputBit.Use;
        case 'Digit1':
          return DoomInputBit.Weapon1;
        case 'Digit2':
          return DoomInputBit.Weapon2;
        case 'Digit3':
          return DoomInputBit.Weapon3;
        case 'ShiftLeft':
        case 'ShiftRight':
          return DoomInputBit.Sprint;
        default:
          break;
      }
      switch (e.key.toLowerCase()) {
        case 'w':
        case 'arrowup':
          return DoomInputBit.Forward;
        case 's':
        case 'arrowdown':
          return DoomInputBit.Back;
        case 'a':
          return DoomInputBit.StrafeLeft;
        case 'd':
          return DoomInputBit.StrafeRight;
        case 'arrowleft':
        case 'q':
          return DoomInputBit.TurnLeft;
        case 'arrowright':
        case 'z':
          return DoomInputBit.TurnRight;
        case ' ':
        case 'f':
        case 'control':
          return DoomInputBit.Fire;
        case 'e':
          return DoomInputBit.Use;
        case '1':
        case '!':
          return DoomInputBit.Weapon1;
        case '2':
        case '@':
          return DoomInputBit.Weapon2;
        case '3':
        case '#':
          return DoomInputBit.Weapon3;
        case 'shift':
          return DoomInputBit.Sprint;
        default:
          return 0;
      }
    };

    const isWindowActive = (): boolean => {
      const winEl = body.closest('.window-frame');
      return Boolean(winEl && winEl.classList.contains('active'));
    };

    const onKeyDown = (e: KeyboardEvent): void => {
      if (!isWindowActive() || e.altKey || e.metaKey) return;
      const tag = ((e.target as HTMLElement | null)?.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.key === 'Tab') {
        e.preventDefault();
        minimapOpen = !minimapOpen;
        if (minimap) minimap.style.display = minimapOpen ? 'block' : 'none';
        if (minimapOpen) lastMinimapDigest = Number.NaN;
        syncHudAndBlit();
        return;
      }
      if (e.key === 'r' || e.key === 'R') {
        const curMode = readSt(DoomStateOffset.Mode) as DoomGameMode;
        if (curMode !== DoomGameMode.Playing || e.shiftKey) {
          e.preventDefault();
          startLevel(curMode === DoomGameMode.Victory ? 0 : readSt(DoomStateOffset.Level));
        }
        return;
      }
      if (e.key === 'Enter') {
        const m = readSt(DoomStateOffset.Mode) as DoomGameMode;
        if (m !== DoomGameMode.Playing) {
          e.preventDefault();
          ovAction?.click();
          return;
        }
      }
      const bit = eventToBit(e);
      if (bit !== 0) {
        e.preventDefault();
        heldMask |= bit;
      }
    };

    const onKeyUp = (e: KeyboardEvent): void => {
      const bit = eventToBit(e);
      if (bit !== 0) heldMask &= ~bit;
    };

    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    window.addEventListener('blur', resetInputs);

    const stepOneFrame = (extraMask: number = 0, extraTurnQ4: number = 0): DoomSnapshot => {
      const frameMask = heldMask | pulseMask | extraMask;
      pulseMask = 0;
      const turn = pendingTurnQ4 + extraTurnQ4;
      pendingTurnQ4 = 0;
      dex.doom_tick(frameMask, turn);
      dex.doom_render();
      const sfx = dex.doom_clear_sfx();
      if (sfxEnabled && sfx !== 0) playDoomSfxMask(sfx);
      syncHudAndBlit();
      framesInSec++;
      const now = Date.now();
      if (now - fpsWindowStart >= 1000) {
        lastFps = Math.max(1, Math.round((framesInSec * 1000) / Math.max(1, now - fpsWindowStart)));
        framesInSec = 0;
        fpsWindowStart = now;
        if (fpsEl) fpsEl.textContent = `${lastFps} FPS`;
      }
      return getSnapshot();
    };

    const timerId = window.setInterval(() => {
      if (isWindowActive()) {
        stepOneFrame();
      }
    }, DOOM_TICK_INTERVAL_MS);

    (window as unknown as Record<string, unknown>).__hros_doom_debug = {
      getSnapshot,
      stepOneFrame,
      startLevel,
      getWasmBytes: () => engine.byteLength,
      isUsingRealHrWasm: () => true,
      getTile: (tx: number, ty: number) =>
        getMem32()[(MEM_MAP_BASE + ((ty * DOOM_MAP_SIZE + tx) << 2)) >> 2],
      getDoorOpen: (tx: number, ty: number) =>
        getMem32()[(MEM_DOOR_BASE + ((ty * DOOM_MAP_SIZE + tx) << 2)) >> 2] & 511,
      setGodMode: (on: boolean) => {
        getMem32()[(MEM_STATE_BASE + 112) >> 2] = on ? 1 : 0;
      },
      getEnemy: (idx: number) => {
        const m32 = getMem32();
        const b = MEM_ENEMIES_BASE + idx * 40;
        return {
          active: m32[b >> 2],
          kind: m32[(b + 4) >> 2],
          x: m32[(b + 8) >> 2],
          y: m32[(b + 12) >> 2],
          hp: m32[(b + 16) >> 2],
          state: m32[(b + 24) >> 2],
        };
      },
      getItem: (idx: number) => {
        const m32 = getMem32();
        const b = MEM_ITEMS_BASE + idx * 24;
        return {
          active: m32[b >> 2],
          kind: m32[(b + 4) >> 2],
          x: m32[(b + 8) >> 2],
          y: m32[(b + 12) >> 2],
        };
      },
    };

    const winEl = body.closest('.window-frame') as HTMLElement | null;
    if (winEl) {
      WINDOW_CLOSE_HOOKS.set(winEl, () => {
        window.clearInterval(timerId);
        window.removeEventListener('mousemove', onWinMouseMove);
        window.removeEventListener('mouseup', onWinMouseUp);
        window.removeEventListener('keydown', onKeyDown);
        window.removeEventListener('keyup', onKeyUp);
        window.removeEventListener('blur', resetInputs);
        resetInputs();
        BOUND_DOM_ELEMENTS.delete(body);
      });
    }
  }
}

export const DoomApp: AppDefinition = {
  id: AppId.Doom,
  name: 'HR-DOOM',
  subtitle: 'HR-Lang 2.5D Raycaster',
  category: 'Games',
  binaryPath: '/bin/hr_doom.elf',
  iconSvg: SVG_ICONS.doom,
  windowIconSvg: SVG_ICONS.doom,
  iconBg: '#7f1d1d',
  iconGlow: '#ef4444',
  defaultWidth: 560,
  defaultHeight: 432,
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: 'HR-DOOM',
  desktopShortcut: true,
  desktopShortcutLabel: 'HR-DOOM',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #7f1d1d; border: 2px solid #fca5a5; border-top: 4px solid #facc15;"><span style="color:#fef08a;font-family:DejaVu Sans Mono,monospace;font-size:8.5px;font-weight:bold;">DOOM</span><span style="display:none;">${SVG_ICONS.doom}</span></div>`,
  cliAliases: ['doom', 'hr-doom', 'hr_doom', 'hr_doom.elf', 'raycaster'],
  renderStaticHtml: () => renderDoomHtml(),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) =>
    bindDoomControls(bodyEl, wm),
  launch: (wm: WindowManagerInterface) => {
    wm.openWindow({
      id: AppId.Doom,
      appId: AppId.Doom,
      binaryPath: '/bin/hr_doom.elf',
      title: 'HR-DOOM — Native HR-Lang Raycaster',
      iconSvg: SVG_ICONS.doom,
      iconBg: 'transparent',
      width: 560,
      height: 432,
      x: 112,
      y: 34,
      contentRenderer: body => {
        applySolidSurface(body, '#ece9d8');
        if (!body.querySelector('#doom-root')) {
          body.innerHTML = renderDoomHtml();
          solidifyDomSurfaces(body);
        }
        bindDoomControls(body, wm);
      },
    });
  },
};
