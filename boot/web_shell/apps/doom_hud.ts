/**
 * DOM — HUD Mugshot, Fog-of-War Automap & Responsive HTML Renderer
 */

import { isStandardRgbBrowser } from '../core/surface';

export const DOOM_FB_WIDTH = 320;
export const DOOM_FB_HEIGHT = 192;
export const DOOM_MAP_SIZE = 16;
export const DOOM_MAX_ENEMIES = 16;
export const DOOM_MAX_ITEMS = 16;
export const DOOM_MAX_PROJ = 12;
export const DOOM_FACE_WIDTH = 36;
export const DOOM_FACE_HEIGHT = 32;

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

/** Draws the shaded 36x32 late-90s HUD marine mugshot synchronously on a 2D canvas. */
export function drawMarineFace(
  ctx: CanvasRenderingContext2D,
  hp: number,
  painT: number,
  firing: boolean,
  mode: DoomGameMode
): void {
  const w = DOOM_FACE_WIDTH;
  const h = DOOM_FACE_HEIGHT;
  ctx.fillStyle = '#0d121a';
  ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = '#526074';
  ctx.lineWidth = 1;
  ctx.strokeRect(0.5, 0.5, w - 1, h - 1);
  // Subtle recessed metallic vignette corners
  ctx.fillStyle = '#18202c';
  ctx.fillRect(2, 2, w - 4, h - 4);
  const dead = mode === DoomGameMode.Dead;
  const skinBase = dead ? '#8b95a5' : painT > 0 ? '#f0958f' : hp <= 25 ? '#c68f6b' : '#e2ae78';
  const skinHi = dead ? '#aeb8c6' : painT > 0 ? '#ffc4bf' : hp <= 25 ? '#dfa884' : '#f5cba0';
  const skinSh = dead ? '#5b6472' : painT > 0 ? '#b24b47' : hp <= 25 ? '#87553b' : '#9c683d';
  // Neck & armored collar
  ctx.fillStyle = '#2d3748';
  ctx.fillRect(8, 26, 20, 5);
  ctx.fillStyle = skinSh;
  ctx.fillRect(13, 24, 10, 4);
  // Sculpted jaw & head silhouette with dark rim
  ctx.fillStyle = '#11161f';
  ctx.fillRect(7, 4, 22, 21);
  ctx.fillRect(9, 24, 18, 3);
  ctx.fillStyle = skinSh;
  ctx.fillRect(8, 5, 20, 19);
  ctx.fillRect(10, 23, 16, 3);
  ctx.fillStyle = skinBase;
  ctx.fillRect(9, 6, 17, 17);
  ctx.fillRect(11, 22, 13, 3);
  // Cheekbone & forehead specular highlights + nose bridge
  ctx.fillStyle = skinHi;
  ctx.fillRect(10, 7, 13, 4);
  ctx.fillRect(10, 15, 4, 3);
  ctx.fillRect(21, 15, 4, 3);
  ctx.fillRect(16, 12, 3, 5);
  ctx.fillStyle = skinSh;
  ctx.fillRect(15, 17, 6, 2);
  // Tactical combat helmet dome / buzzcut brow
  ctx.fillStyle = '#1f2937';
  ctx.fillRect(6, 2, 24, 6);
  ctx.fillRect(6, 7, 3, 7);
  ctx.fillRect(27, 7, 3, 7);
  ctx.fillStyle = '#475569';
  ctx.fillRect(8, 3, 18, 2);
  ctx.fillStyle = '#94a3b8';
  ctx.fillRect(10, 3, 8, 1);
  // Battle damage grit / blood streaks when wounded
  if (hp <= 55 && !dead && mode !== DoomGameMode.Victory) {
    ctx.fillStyle = '#7f1d1d';
    ctx.fillRect(10, 9, 2, 3);
    ctx.fillRect(23, 16, 3, 1);
  }
  if (hp <= 25 && !dead && mode !== DoomGameMode.Victory) {
    ctx.fillStyle = '#991b1b';
    ctx.fillRect(22, 8, 3, 3);
    ctx.fillRect(23, 11, 2, 5);
    ctx.fillRect(11, 18, 2, 4);
  }
  if (dead) {
    ctx.fillStyle = '#0f172a';
    for (let i = 0; i < 4; i++) {
      ctx.fillRect(11 + i, 12 + i, 1.5, 1.5);
      ctx.fillRect(14 - i, 12 + i, 1.5, 1.5);
      ctx.fillRect(20 + i, 12 + i, 1.5, 1.5);
      ctx.fillRect(23 - i, 12 + i, 1.5, 1.5);
    }
    ctx.fillStyle = '#334155';
    ctx.fillRect(13, 21, 10, 2);
    return;
  }
  // Brow shadow
  ctx.fillStyle = '#291a12';
  ctx.fillRect(10, 11, 6, 1.5);
  ctx.fillRect(20, 11, 6, 1.5);
  if (mode === DoomGameMode.Victory) {
    ctx.fillStyle = '#090d14';
    ctx.fillRect(9, 11, 8, 5);
    ctx.fillRect(19, 11, 8, 5);
    ctx.fillRect(17, 12, 2, 2);
    ctx.fillStyle = '#38bdf8';
    ctx.fillRect(10, 12, 4, 1.5);
    ctx.fillRect(20, 12, 4, 1.5);
  } else {
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(11, 13, 4, 2);
    ctx.fillRect(21, 13, 4, 2);
    ctx.fillStyle = firing ? '#dc2626' : '#0f172a';
    ctx.fillRect(12, 13, 2, 2);
    ctx.fillRect(22, 13, 2, 2);
  }
  // Expression mouth
  if (painT > 0) {
    ctx.fillStyle = '#450a0a';
    ctx.fillRect(13, 20, 10, 4);
    ctx.fillStyle = '#fca5a5';
    ctx.fillRect(15, 22, 6, 1);
  } else if (firing) {
    ctx.fillStyle = '#111827';
    ctx.fillRect(12, 20, 12, 4);
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(13, 21, 10, 2);
  } else if (hp > 55) {
    ctx.fillStyle = '#4a2511';
    ctx.fillRect(14, 21, 8, 1.5);
    ctx.fillRect(22, 20, 2, 1.5);
  } else {
    ctx.fillStyle = '#5c1919';
    ctx.fillRect(14, 21, 8, 1.5);
    ctx.fillRect(12, 22, 2, 1.5);
    ctx.fillRect(22, 22, 2, 1.5);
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
  let h = (level * 31 + kills * 131 + pxQ6 * 977 + pyQ6 * 1999 + angQ5 * 3571) | 0;
  const seenOff = MEM_SEEN_BASE >> 2;
  const mapOff = MEM_MAP_BASE >> 2;
  const doorOff = MEM_DOOR_BASE >> 2;
  for (let idx = 0; idx < DOOM_MAP_SIZE * DOOM_MAP_SIZE; idx++) {
    const s = mem32[seenOff + idx];
    if (s !== 0) {
      const tile = mem32[mapOff + idx];
      const openBit = (tile === 4 || tile === 6) && (mem32[doorOff + idx] & 511) >= 200 ? 4 : 0;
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

/** Renders the 1:1 SSoT Fog-of-War Automap (explored walls, distinct pillar vs. barrel icons, LOS-only foes). */
export function renderMinimapFromWasm(ctx: CanvasRenderingContext2D, mem32: Int32Array): void {
  const cell = MINIMAP_CELL_PX;
  const side = DOOM_MAP_SIZE * cell;
  ctx.fillStyle = '#060910';
  ctx.fillRect(0, 0, side, side);
  const seenOff = MEM_SEEN_BASE >> 2;
  const mapOff = MEM_MAP_BASE >> 2;
  const doorOff = MEM_DOOR_BASE >> 2;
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
      if (tile === 4 || tile === 6) {
        const openQ8 = mem32[doorOff + idx] & 511;
        if (openQ8 >= 200) {
          ctx.fillStyle = '#1e293b';
          ctx.fillRect(rx, ry, cell, cell);
          continue;
        }
        ctx.fillStyle = tile === 6 ? '#3b82f6' : '#facc15';
        ctx.fillRect(rx, ry + 1, cell - 1, cell - 3);
        continue;
      }
      if (tile === 7) {
        // Distinct hollow framed hazard pillar (never confused with explosive barrels)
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
    ctx.fillStyle = kind === 5 ? '#38bdf8' : kind === 1 ? '#f8fafc' : kind >= 6 ? '#a855f7' : '#fde047';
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
    'background-color:#f4f2e8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;color:#0f172a;font-size:10px;font-weight:bold;height:20px;line-height:17px;padding:0 6px;white-space:nowrap;box-sizing:border-box;cursor:pointer;';
  const padBtnCss =
    'background-color:#f4f2e8;border-top:1px solid #ffffff;border-left:1px solid #ffffff;border-right:1px solid #7f9db9;border-bottom:1px solid #7f9db9;color:#0f172a;font-size:9px;font-weight:bold;height:18px;line-height:15px;padding:0 5px;white-space:nowrap;flex-shrink:0;box-sizing:border-box;cursor:pointer;touch-action:none;';
  const deckBtnCss =
    'background-color:#1e293b;border-top:1px solid #475569;border-left:1px solid #475569;border-right:1px solid #0f172a;border-bottom:1px solid #0f172a;color:#e2e8f0;font-size:12px;font-weight:bold;min-width:46px;min-height:44px;border-radius:4px;display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;cursor:pointer;touch-action:none;user-select:none;';
  const overlayBg = isStandardRgbBrowser() ? 'rgba(9,13,22,0.82)' : '#0f172a';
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
        <button id="doom-btn-map" title="Toggle Fog-of-War Automap (Tab / M)" style="${btnCss}">Map</button>
        <button id="doom-btn-mlook" title="Toggle FPS Pointer-Lock Mouselook (Esc to release)" style="${btnCss}display:none;">Mouselook</button>
        <button id="doom-btn-sfx" title="Toggle Retro Synth SFX" style="${btnCss}">SFX: ON</button>
        <button id="doom-btn-src" title="Inspect DOM HR-Lang Engine Source" style="${btnCss}color:#003c74;">.hr Src</button>
        <span style="flex:1;min-width:0;"></span>
        <span id="doom-wasm-badge" style="font-family:DejaVu Sans Mono,monospace;font-size:9.5px;color:#15803d;font-weight:bold;font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;">DOM-WASM</span>
      </div>

      <!-- 2.5D Raycaster Viewport (aspect-ratio preserved via object-fit:contain) -->
      <div id="doom-stage" style="position:relative;flex:1 1 auto;min-height:0;display:flex;align-items:center;justify-content:center;background-color:#070a0f;margin:4px 6px 0 6px;border-top:2px solid #0d1117;border-left:2px solid #0d1117;border-right:2px solid #525d6e;border-bottom:1px solid #0d1117;overflow:hidden;cursor:crosshair;touch-action:none;">
        <canvas id="doom-canvas" width="${DOOM_FB_WIDTH}" height="${DOOM_FB_HEIGHT}" style="width:100%;height:100%;object-fit:contain;display:block;image-rendering:pixelated;touch-action:none;"></canvas>
        <canvas id="doom-minimap" width="112" height="112" style="display:none;position:absolute;top:6px;right:6px;width:112px;height:112px;border:1px solid #38bdf8;background-color:#060910;image-rendering:pixelated;pointer-events:none;"></canvas>
        <div id="doom-msg-banner" style="display:none;position:absolute;top:6px;left:6px;background-color:#0f172a;color:#fde047;border:1px solid #ca8a04;padding:2px 7px;font-family:DejaVu Sans Mono,monospace;font-size:10px;font-weight:bold;pointer-events:none;"></div>
        <div id="doom-overlay" style="display:none;position:absolute;inset:0;background-color:${overlayBg};color:#ffffff;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:16px;text-align:center;cursor:default;">
          <div id="doom-ov-eyebrow" style="font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#94a3b8;letter-spacing:2px;font-weight:bold;">D O M</div>
          <div id="doom-ov-title" style="font-size:20px;font-weight:bold;color:#facc15;letter-spacing:1px;">SECTOR CLEAR</div>
          <div id="doom-ov-sub" style="font-size:11px;color:#e2e8f0;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;"></div>
          <button id="doom-ov-action" style="background-color:#e3efff;border-top:2px solid #ffffff;border-left:2px solid #ffffff;border-right:2px solid #003c74;border-bottom:2px solid #003c74;color:#003c74;font-size:11px;font-weight:bold;padding:5px 18px;cursor:pointer;">Continue</button>
        </div>
      </div>

      <!-- Portrait / Mobile Dual-Thumb Touch Deck (>= 44x44 px touch targets + Strafe L/R) -->
      <div id="doom-touch-deck" style="display:none;flex:0 0 auto;margin:2px 6px;padding:10px 12px;background-color:#0f172a;border:1px solid #334155;align-items:center;justify-content:space-between;gap:12px;box-sizing:border-box;">
        <div style="display:grid;grid-template-columns:repeat(3,48px);grid-template-rows:repeat(2,44px);gap:6px;">
          <button class="doom-pad-btn" data-bit="${DoomInputBit.StrafeLeft}" title="Strafe Left" style="${deckBtnCss}font-size:10px;">SL</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Forward}" title="Forward" style="${deckBtnCss}">&#9650;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.StrafeRight}" title="Strafe Right" style="${deckBtnCss}font-size:10px;">SR</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnLeft}" title="Turn Left" style="${deckBtnCss}">&#9664;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Back}" title="Back" style="${deckBtnCss}">&#9660;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnRight}" title="Turn Right" style="${deckBtnCss}">&#9654;</button>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px;align-items:stretch;min-width:96px;">
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Fire}" style="${deckBtnCss}min-height:52px;background-color:#7f1d1d;border-top-color:#ef4444;border-left-color:#ef4444;color:#fef2f2;font-size:13px;letter-spacing:1px;">FIRE</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Use}" style="${deckBtnCss}min-height:42px;background-color:#1e3a8a;border-top-color:#3b82f6;border-left-color:#3b82f6;color:#eff6ff;font-size:11px;">USE</button>
        </div>
      </div>

      <!-- Gritty Late-90s Riveted Gunmetal FPS Status Bar -->
      <div style="flex:0 0 auto;min-height:44px;margin:0 6px 2px 6px;background-color:#262c35;border-top:2px solid #525d6e;border-left:2px solid #475262;border-right:2px solid #0d1117;border-bottom:2px solid #0d1117;padding:3px 7px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;row-gap:3px;column-gap:5px;box-sizing:border-box;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;">
        <div style="width:50px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-ammo" style="font-size:14px;font-weight:bold;color:#fbbf24;line-height:1.1;">60</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">AMMO</div>
        </div>
        <div style="width:54px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-hp" style="font-size:14px;font-weight:bold;color:#4ade80;line-height:1.1;">100%</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">HEALTH</div>
        </div>
        <div id="doom-hud-face" style="width:${DOOM_FACE_WIDTH}px;height:${DOOM_FACE_HEIGHT}px;flex-shrink:0;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #525d6e;border-bottom:1px solid #525d6e;">
          <canvas id="doom-hud-face-cv" width="${DOOM_FACE_WIDTH}" height="${DOOM_FACE_HEIGHT}" style="width:${DOOM_FACE_WIDTH}px;height:${DOOM_FACE_HEIGHT}px;display:block;image-rendering:pixelated;"></canvas>
        </div>
        <div style="width:50px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-armor" style="font-size:14px;font-weight:bold;color:#38bdf8;line-height:1.1;">25%</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">ARMOR</div>
        </div>
        <div style="display:flex;gap:3px;flex-shrink:0;">
          <button class="doom-weap-btn" data-weap="1" style="background-color:#1f2630;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:9px;font-weight:bold;height:24px;padding:2px 6px;cursor:pointer;box-sizing:border-box;">1:PST</button>
          <button class="doom-weap-btn" data-weap="2" style="background-color:#1f2630;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:9px;font-weight:bold;height:24px;padding:2px 6px;cursor:pointer;box-sizing:border-box;">2:SHG</button>
          <button class="doom-weap-btn" data-weap="3" style="background-color:#1f2630;border:1px solid #475569;color:#cbd5e1;font-family:DejaVu Sans Mono,monospace;font-size:9px;font-weight:bold;height:24px;padding:2px 6px;cursor:pointer;box-sizing:border-box;">3:PLS</button>
        </div>
        <div style="width:44px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-key" style="font-size:9px;font-weight:bold;color:#64748b;line-height:1.5;">--</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">KEY</div>
        </div>
        <div style="width:50px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-kills" style="font-size:11px;font-weight:bold;color:#f87171;line-height:1.25;">0/8</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">KILLS</div>
        </div>
        <div style="width:56px;text-align:center;background-color:#0b0f15;border-top:1px solid #040608;border-left:1px solid #040608;border-right:1px solid #4a5568;border-bottom:1px solid #4a5568;padding:2px 2px 1px 2px;box-sizing:border-box;flex-shrink:0;">
          <div id="doom-hud-score" style="font-size:11px;font-weight:bold;color:#e2e8f0;line-height:1.25;">0</div>
          <div style="font-size:7px;color:#94a3b8;font-family:DejaVu Sans,sans-serif;font-weight:bold;letter-spacing:0.6px;">SCORE</div>
        </div>
      </div>

      <!-- Desktop Key Hint & Compact Control Strip -->
      <div id="doom-bottom-strip" style="flex:0 0 24px;background-color:#ece9d8;border-top:1px solid #aca899;padding:1px 6px;display:flex;align-items:center;justify-content:space-between;gap:5px;font-size:8.5px;color:#334155;box-sizing:border-box;overflow:hidden;">
        <div id="doom-desktop-pads" style="display:flex;align-items:center;gap:2px;flex-shrink:0;">
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnLeft}" style="${padBtnCss}">&#9664;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Forward}" style="${padBtnCss}">&#9650;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Back}" style="${padBtnCss}">&#9660;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.TurnRight}" style="${padBtnCss}">&#9654;</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Fire}" style="${padBtnCss}color:#b91c1c;">FIRE</button>
          <button class="doom-pad-btn" data-bit="${DoomInputBit.Use}" style="${padBtnCss}color:#003c74;">USE [E]</button>
        </div>
        <span id="doom-key-hint" style="white-space:nowrap;flex:1;text-align:center;min-width:0;overflow:hidden;text-overflow:ellipsis;">WASD &#8226; Drag/Mouse &#8226; Space/LMB: Fire &#8226; E/RMB: Use &#8226; 1-3</span>
        <span id="doom-hud-fps" style="min-width:44px;margin-right:10px;flex-shrink:0;text-align:right;font-family:DejaVu Sans Mono,monospace;font-variant-numeric:tabular-nums;">30 FPS</span>
      </div>
    </div>
  `;
}
