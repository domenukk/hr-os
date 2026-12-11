/**
 * DOM — Thin Cobalt Web Shell Host for the Native HR-Lang Raycasting Engine
 * =========================================================================
 * 100% of game state, trig LUT, DDA raycasting, procedural 16x16 wall texturing,
 * auto-closing sliding & keycard-locked doors, fog-of-war automap, Z-buffered
 * billboards, 3 weapons + emergency reserve, explosive barrel chains, knockback,
 * camera shake, 4 enemy archetypes (incl. Cyber-Baron boss), and 3 distinct
 * looping sectors (`E1M1`, `E1M2`, `E1M3`) run inside real WebAssembly compiled
 * from `boot/src/apps/doom_{engine,levels,textures,vfx,sprites,weapons,renderer}.hr`.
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
import { applySolidSurface, isStandardRgbBrowser, solidifyDomSurfaces } from '../core/surface';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';
import { SVG_ICONS } from '../ui/icons';
import { openFileInEditor } from './editor';
import { playDomSfxMask } from './doom_sfx';

const EMBEDDED_DOOM_ENGINE_WASM_B64 = '__HROS_DOOM_ENGINE_WASM_B64__';
const EMBEDDED_DOOM_ENGINE_HR_SRC_B64 = '__HROS_DOOM_ENGINE_HR_SRC_B64__';
const DOOM_EXFAT_HR_FILES: readonly string[] = [
  '/mnt/exfat/doom_engine.hr',
  '/mnt/exfat/doom_levels.hr',
  '/mnt/exfat/doom_textures.hr',
  '/mnt/exfat/doom_vfx.hr',
  '/mnt/exfat/doom_sprites.hr',
  '/mnt/exfat/doom_weapons.hr',
  '/mnt/exfat/doom_renderer.hr',
];
const DOOM_BUNDLE_HR_PATH = '/mnt/exfat/doom_bundle.hr';

import {
  DOOM_FACE_HEIGHT,
  DOOM_FACE_WIDTH,
  DOOM_FB_HEIGHT,
  DOOM_FB_WIDTH,
  DOOM_MAP_SIZE,
  DOOM_MAX_ENEMIES,
  DOOM_MAX_ITEMS,
  DoomGameMode,
  DoomInputBit,
  DoomStateOffset,
  MEM_DOOR_BASE,
  MEM_ENEMIES_BASE,
  MEM_FB_BASE,
  MEM_ITEMS_BASE,
  MEM_MAP_BASE,
  MEM_SEEN_BASE,
  MEM_STATE_BASE,
  computeMinimapDigest,
  drawMarineFace,
  renderDoomHtml,
  renderMinimapFromWasm,
} from './doom_hud';
export { DoomGameMode, DoomInputBit, renderDoomHtml };

const DOOM_TICK_INTERVAL_MS = 33;
const DOOM_MAX_ACCUM_MS = 198;
const DOOM_MAX_SUBSTEPS = 6;
const MOUSE_TURN_SENSITIVITY_Q4 = 9;
const POINTER_LOCK_SENSITIVITY_Q4 = 6;
const DRAG_CLICK_THRESHOLD_PX = 5;
const PORTRAIT_DECK_MAX_VIEWPORT_W = 700;

const DOM_SECTOR_LABELS: readonly string[] = [
  'E1M1: Cobalt Hangar',
  'E1M2: Toxic Reactor',
  'E1M3: Cyber Sanctum',
];

const DOM_MESSAGES: Readonly<Record<number, string>> = {
  1: '+ Medkit (+HP)',
  2: '+ Shotgun Shells',
  3: '+ Plasma Cells',
  4: '+ Combat Armor',
  5: '★ BLUE KEYCARD acquired!',
  6: '★ PUMP SHOTGUN [2] acquired!',
  7: '★ PLASMA RIFLE [3] acquired!',
  8: 'Locked — Requires BLUE KEYCARD',
  9: '▸ Blast door opening...',
  10: 'KABOOM! Barrel detonated!',
  11: '✓ SECTOR CLEAR! Portal activated!',
  12: 'Out of ammo — Switched to Pistol [1]',
  13: '★ CYBER-BARON DESTROYED! (+1200)',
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
  readonly lvlTicks: number;
  readonly score: number;
  readonly msgId: number;
  readonly aggroArmed: boolean;
  readonly minimapOpen: boolean;
}

function decodeBase64WasmBytes(b64: string): Uint8Array {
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

function decodeEmbeddedDomSource(): string {
  const bytes = decodeBase64WasmBytes(EMBEDDED_DOOM_ENGINE_HR_SRC_B64);
  if (bytes.byteLength === 0) return '';
  if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

function instantiateDomWasm(): { readonly exports: DoomWasmExports; readonly byteLength: number } {
  const bytes = decodeBase64WasmBytes(EMBEDDED_DOOM_ENGINE_WASM_B64);
  if (bytes.byteLength < 8) {
    throw new Error('DOM WebAssembly engine binary missing (run boot/web_shell/build.py)');
  }
  const mod = new WebAssembly.Module(bytes.buffer as ArrayBuffer);
  const imports: WebAssembly.Imports = {};
  for (const imp of WebAssembly.Module.imports(mod)) {
    const ns = (imports[imp.module] as Record<string, WebAssembly.ImportValue>) || {};
    ns[imp.name] = () => 0;
    imports[imp.module] = ns;
  }
  const inst = new WebAssembly.Instance(mod, imports);
  const exports = inst.exports as unknown as DoomWasmExports;
  const MIN_DOOM_WASM_PAGES = 16;
  const curPages = Math.floor(exports.memory.buffer.byteLength / 65536);
  if (curPages < MIN_DOOM_WASM_PAGES) {
    exports.memory.grow(MIN_DOOM_WASM_PAGES - curPages);
  }
  return { exports, byteLength: bytes.byteLength };
}

function formatSectorTime(lvlTicks: number): string {
  const totalSec = Math.max(0, Math.floor((lvlTicks * DOOM_TICK_INTERVAL_MS) / 1000));
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}:${secs < 10 ? '0' : ''}${secs}`;
}

export function bindDoomControls(body: HTMLElement, wm?: WindowManagerInterface): void {
  if (BOUND_DOM_ELEMENTS.has(body)) return;
  BOUND_DOM_ELEMENTS.add(body);

  const canvas = body.querySelector('#doom-canvas') as HTMLCanvasElement | null;
  const minimap = body.querySelector('#doom-minimap') as HTMLCanvasElement | null;
  const stage = body.querySelector('#doom-stage') as HTMLElement | null;
  const touchDeck = body.querySelector('#doom-touch-deck') as HTMLElement | null;
  const desktopPads = body.querySelector('#doom-desktop-pads') as HTMLElement | null;
  const keyHint = body.querySelector('#doom-key-hint') as HTMLElement | null;
  const msgEl = body.querySelector('#doom-msg-banner') as HTMLElement | null;
  const overlay = body.querySelector('#doom-overlay') as HTMLElement | null;
  const ovTitle = body.querySelector('#doom-ov-title') as HTMLElement | null;
  const ovSub = body.querySelector('#doom-ov-sub') as HTMLElement | null;
  const ovAction = body.querySelector('#doom-ov-action') as HTMLButtonElement | null;
  const levelSel = body.querySelector('#doom-level-select') as HTMLSelectElement | null;
  const newBtn = body.querySelector('#doom-btn-new') as HTMLElement | null;
  const mapBtn = body.querySelector('#doom-btn-map') as HTMLElement | null;
  const mlookBtn = body.querySelector('#doom-btn-mlook') as HTMLElement | null;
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
    engine = instantiateDomWasm();
  } catch (err) {
    if (stage) {
      stage.innerHTML = `<div style="padding:16px;color:#fecaca;font-family:monospace;font-size:11px;">[DOM ERROR] ${escapeHtml(String(err))}</div>`;
    }
    return;
  }

  const dex = engine.exports;
  if (badgeEl) {
    badgeEl.textContent = `DOM ${(engine.byteLength / 1024).toFixed(1)}K`;
  }

  const faceCv = body.querySelector('#doom-hud-face-cv') as HTMLCanvasElement | null;
  const ctx2d = canvas?.getContext('2d') || null;
  const miniCtx = minimap?.getContext('2d') || null;
  const faceCtx = faceCv?.getContext('2d') || null;
  const imgData = ctx2d ? ctx2d.createImageData(DOOM_FB_WIDTH, DOOM_FB_HEIGHT) : null;

  let heldMask = 0;
  let pulseMask = 0;
  let pendingTurnQ4 = 0;
  let dragging = false;
  let activeTouchId: number | null = null;
  let movedPx = 0;
  let lastClientX = 0;
  let minimapOpen = true;
  let sfxEnabled = true;
  let paused = false;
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
  let liveFramesInSec = 0;
  let fpsWindowStart = Date.now();
  let lastLiveFps = 30;
  let lastTickWallMs = Date.now();
  let accumMs = 0;

  if (minimap) minimap.style.display = 'block';
  if (stage) applySolidSurface(stage, '#070a0f');

  const supportsPointerLock =
    isStandardRgbBrowser() &&
    Boolean(stage && typeof stage.requestPointerLock === 'function');
  if (mlookBtn && supportsPointerLock) {
    mlookBtn.style.display = 'inline-block';
  }

  const isPointerLocked = (): boolean =>
    Boolean(stage && typeof document !== 'undefined' && document.pointerLockElement === stage);

  const syncResponsiveDeck = (): void => {
    const vw = typeof window !== 'undefined' ? window.innerWidth : 1024;
    const vh = typeof window !== 'undefined' ? window.innerHeight : 768;
    const isPortraitTouch = vw <= PORTRAIT_DECK_MAX_VIEWPORT_W && vh > vw;
    if (touchDeck) touchDeck.style.display = isPortraitTouch ? 'flex' : 'none';
    if (desktopPads) desktopPads.style.display = isPortraitTouch ? 'none' : 'flex';
    if (keyHint) {
      keyHint.textContent = isPortraitTouch
        ? 'Drag stage: Turn • Tap: Fire'
        : 'WASD • Drag/Mouse • Space/LMB: Fire • E/RMB: Use • 1-3';
    }
    if (badgeEl) {
      badgeEl.style.display = vw < 430 ? 'none' : 'inline';
    }
    if (mlookBtn && supportsPointerLock) {
      mlookBtn.style.display = isPortraitTouch ? 'none' : 'inline-block';
    }
  };
  syncResponsiveDeck();

  const weapBtns: Array<{ readonly el: HTMLElement; readonly id: number }> = [];
  body.querySelectorAll('.doom-weap-btn').forEach(btn => {
    const el = btn as HTMLElement;
    weapBtns.push({ el, id: parseInt(el.getAttribute('data-weap') || '1', 10) });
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
      lvlTicks: rd(DoomStateOffset.LvlTicks),
      score: rd(DoomStateOffset.Score),
      msgId: rd(DoomStateOffset.MsgId),
      aggroArmed: rd(DoomStateOffset.AggroArmed) !== 0,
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
    const hitT = m32[(MEM_STATE_BASE + DoomStateOffset.HitT) >> 2];
    if (ammoEl && snap.ammo !== lastAmmo) {
      lastAmmo = snap.ammo;
      ammoEl.textContent = String(snap.ammo);
    }
    if (hpEl && snap.hp !== lastHp) {
      lastHp = snap.hp;
      hpEl.textContent = `${snap.hp}%`;
      hpEl.style.color = snap.hp <= 25 ? '#f87171' : snap.hp <= 55 ? '#fbbf24' : '#4ade80';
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
        keyEl.style.color = hasBlue ? '#38bdf8' : '#64748b';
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
        el.style.opacity = owned ? '1' : '0.38';
        applySolidSurface(el, active ? '#92400e' : '#1f2630');
        el.style.color = active ? '#fef08a' : '#cbd5e1';
        el.style.borderColor = active ? '#f59e0b' : '#475569';
      }
    }

    const firing = muzzleT > 0 || hitT > 0;
    const hpTier = snap.hp <= 25 ? 0 : snap.hp <= 55 ? 1 : 2;
    const faceKey = `${hpTier}:${painT > 0 ? 1 : 0}:${firing ? 1 : 0}:${snap.mode}`;
    if (faceKey !== lastFaceKey) {
      lastFaceKey = faceKey;
      if (faceEl) faceEl.dataset.faceState = faceKey;
      if (faceCtx) drawMarineFace(faceCtx, snap.hp, painT, firing, snap.mode);
    }

    if (msgEl && snap.msgId !== lastMsgId) {
      lastMsgId = snap.msgId;
      const text = DOM_MESSAGES[snap.msgId];
      if (text) {
        msgEl.textContent = text;
        msgEl.style.display = 'block';
      } else {
        msgEl.style.display = 'none';
      }
    }

    if (overlay && snap.mode !== lastOverlayMode) {
      lastOverlayMode = snap.mode;
      const timeStr = formatSectorTime(snap.lvlTicks);
      if (snap.mode === DoomGameMode.LevelClear) {
        if (isPointerLocked() && document.exitPointerLock) document.exitPointerLock();
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = `${DOM_SECTOR_LABELS[snap.level] || 'SECTOR'} CLEAR!`;
          ovTitle.style.color = '#4ade80';
        }
        if (ovSub) ovSub.textContent = `Kills: ${snap.kills}/${snap.totalEnemies}  •  Time: ${timeStr}  •  Score: ${snap.score}`;
        if (ovAction) ovAction.textContent = 'Next Sector →';
      } else if (snap.mode === DoomGameMode.Victory) {
        if (isPointerLocked() && document.exitPointerLock) document.exitPointerLock();
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = 'VICTORY — ALL SECTORS CLEARED!';
          ovTitle.style.color = '#facc15';
        }
        if (ovSub) ovSub.textContent = `Kills: ${snap.kills}/${snap.totalEnemies}  •  Time: ${timeStr}  •  Final Score: ${snap.score}`;
        if (ovAction) ovAction.textContent = 'Play Again';
      } else if (snap.mode === DoomGameMode.Dead) {
        if (isPointerLocked() && document.exitPointerLock) document.exitPointerLock();
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = 'YOU WERE FRAGGED';
          ovTitle.style.color = '#f87171';
        }
        if (ovSub) ovSub.textContent = `${DOM_SECTOR_LABELS[snap.level] || 'E1M1'}  •  Kills: ${snap.kills}/${snap.totalEnemies}  •  Score: ${snap.score}`;
        const isTouch = typeof window !== 'undefined' && window.innerWidth <= PORTRAIT_DECK_MAX_VIEWPORT_W && window.innerHeight > window.innerWidth;
        if (ovAction) ovAction.textContent = isTouch ? 'Respawn' : 'Respawn [R]';
      } else if (!paused) {
        overlay.style.display = 'none';
      }
    }
  };

  const resetInputs = (): void => {
    heldMask = 0;
    pulseMask = 0;
    pendingTurnQ4 = 0;
    dragging = false;
    activeTouchId = null;
    movedPx = 0;
  };

  const setPaused = (next: boolean): void => {
    const curMode = readSt(DoomStateOffset.Mode) as DoomGameMode;
    if (curMode !== DoomGameMode.Playing) {
      paused = false;
      return;
    }
    paused = next;
    resetInputs();
    lastTickWallMs = Date.now();
    accumMs = 0;
    if (paused && isPointerLocked() && document.exitPointerLock) {
      document.exitPointerLock();
    }
    if (overlay) {
      if (paused) {
        overlay.style.display = 'flex';
        if (ovTitle) {
          ovTitle.textContent = 'PAUSED';
          ovTitle.style.color = '#facc15';
        }
        if (ovSub) ovSub.textContent = `${DOM_SECTOR_LABELS[readSt(DoomStateOffset.Level)] || 'E1M1'}  •  Press P to resume`;
        if (ovAction) ovAction.textContent = 'Resume [P]';
      } else {
        overlay.style.display = 'none';
        lastOverlayMode = DoomGameMode.Playing;
      }
    }
  };

  const startLevel = (lv: number): void => {
    paused = false;
    resetInputs();
    lastMinimapDigest = Number.NaN;
    accumMs = 0;
    lastTickWallMs = Date.now();
    dex.doom_init(lv);
    dex.doom_render();
    syncHudAndBlit();
  };

  const cycleWeapon = (dir: number): void => {
    const owned = readSt(DoomStateOffset.WeaponsOwned);
    const cur = readSt(DoomStateOffset.Weapon);
    const order = [1, 2, 3].filter(id => (owned & (1 << (id - 1))) !== 0);
    if (order.length < 2) return;
    const idx = Math.max(0, order.indexOf(cur));
    const next = order[(idx + dir + order.length) % order.length];
    pulseMask |= next === 2 ? DoomInputBit.Weapon2 : next === 3 ? DoomInputBit.Weapon3 : DoomInputBit.Weapon1;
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
  const toggleMinimap = (): void => {
    minimapOpen = !minimapOpen;
    if (minimap) minimap.style.display = minimapOpen ? 'block' : 'none';
    if (minimapOpen) lastMinimapDigest = Number.NaN;
    syncHudAndBlit();
  };
  if (mapBtn) {
    mapBtn.onclick = () => {
      toggleMinimap();
      if (typeof mapBtn.blur === 'function') mapBtn.blur();
    };
  }
  if (mlookBtn && supportsPointerLock && stage) {
    mlookBtn.onclick = () => {
      if (isPointerLocked()) {
        document.exitPointerLock?.();
      } else {
        try {
          stage.requestPointerLock();
        } catch (err) {
          console.debug('[DOM] Pointer lock unavailable:', err);
        }
      }
      if (typeof mlookBtn.blur === 'function') mlookBtn.blur();
    };
  }
  if (sfxBtn) {
    sfxBtn.onclick = () => {
      sfxEnabled = !sfxEnabled;
      sfxBtn.textContent = sfxEnabled ? 'SFX: ON' : 'SFX: OFF';
      if (typeof sfxBtn.blur === 'function') sfxBtn.blur();
    };
  }
  if (srcBtn) {
    srcBtn.onclick = () => {
      const readPath = (p: string): string =>
        EXFAT_SERVICE.readFile(p) || VFS_INSTANCE.readFile(p) || '';
      let src = readPath(DOOM_BUNDLE_HR_PATH);
      if (!src || src.length < 256) {
        const parts = DOOM_EXFAT_HR_FILES.map(readPath);
        src = parts.every(part => part.length >= 64)
          ? parts.join('\n')
          : decodeEmbeddedDomSource();
        if (src.length > 0) {
          EXFAT_SERVICE.writeFile(DOOM_BUNDLE_HR_PATH, src);
          VFS_INSTANCE.writeFile(DOOM_BUNDLE_HR_PATH, src);
        }
      }
      const targetWm = wm || window.__hros_wm;
      if (targetWm && src) openFileInEditor(targetWm, DOOM_BUNDLE_HR_PATH, String(src));
    };
  }
  if (ovAction) {
    ovAction.onclick = () => {
      if (paused) {
        setPaused(false);
        return;
      }
      const m = readSt(DoomStateOffset.Mode) as DoomGameMode;
      if (m === DoomGameMode.LevelClear) {
        resetInputs();
        lastMinimapDigest = Number.NaN;
        accumMs = 0;
        lastTickWallMs = Date.now();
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

  const touchCleanups: Array<() => void> = [];
  const onTouch = (el: EventTarget, type: string, fn: (ev: TouchEvent) => void): void => {
    const h = fn as EventListener;
    el.addEventListener(type, h, { passive: false });
    touchCleanups.push(() => el.removeEventListener(type, h));
  };
  body.querySelectorAll('.doom-pad-btn').forEach(btn => {
    const el = btn as HTMLElement;
    const bit = parseInt(el.getAttribute('data-bit') || '0', 10);
    const press = () => { heldMask |= bit; };
    const release = () => { heldMask &= ~bit; };
    el.onmousedown = press;
    el.onmouseup = release;
    el.onmouseleave = release;
    onTouch(el, 'touchstart', ev => { ev.preventDefault(); press(); });
    const touchRelease = (ev: TouchEvent) => { ev.preventDefault(); release(); };
    onTouch(el, 'touchend', touchRelease);
    onTouch(el, 'touchcancel', touchRelease);
  });

  const pointerEl = stage || canvas;
  if (canvas && pointerEl) {
    const isInteractiveChild = (target: EventTarget | null): boolean => {
      const el = target as HTMLElement | null;
      return Boolean(el && typeof el.closest === 'function' && (el.closest('#doom-overlay') || el.closest('button')));
    };
    const findTouch = (list: TouchList, id: number): Touch | null => {
      for (let i = 0; i < list.length; i++) if (list[i].identifier === id) return list[i];
      return null;
    };
    pointerEl.oncontextmenu = (ev: MouseEvent) => {
      if (isInteractiveChild(ev.target)) return;
      ev.preventDefault();
    };
    pointerEl.onmousedown = (ev: MouseEvent) => {
      if (isInteractiveChild(ev.target)) return;
      if (ev.button === 2) {
        ev.preventDefault();
        pulseMask |= DoomInputBit.Use;
        return;
      }
      if (ev.button !== 0) return;
      ev.preventDefault();
      if (isPointerLocked()) {
        heldMask |= DoomInputBit.Fire;
        return;
      }
      dragging = true;
      movedPx = 0;
      lastClientX = ev.clientX;
    };
    const onWinMouseMove = (ev: MouseEvent): void => {
      if (isPointerLocked()) {
        pendingTurnQ4 += Math.round((ev.movementX || 0) * POINTER_LOCK_SENSITIVITY_Q4);
        return;
      }
      if (!dragging) return;
      const dx = ev.clientX - lastClientX;
      lastClientX = ev.clientX;
      movedPx += Math.abs(dx);
      pendingTurnQ4 += Math.round(dx * MOUSE_TURN_SENSITIVITY_Q4);
    };
    const onWinMouseUp = (ev: MouseEvent): void => {
      if (isPointerLocked() && ev.button === 0) {
        heldMask &= ~DoomInputBit.Fire;
        return;
      }
      if (!dragging) return;
      dragging = false;
      if (movedPx <= DRAG_CLICK_THRESHOLD_PX) pulseMask |= DoomInputBit.Fire;
    };
    const onStageWheel = (ev: WheelEvent): void => {
      if (isInteractiveChild(ev.target) || ev.deltaY === 0) return;
      ev.preventDefault();
      cycleWeapon(ev.deltaY > 0 ? 1 : -1);
    };
    const onPointerLockChange = (): void => {
      if (!mlookBtn) return;
      const locked = isPointerLocked();
      mlookBtn.textContent = locked ? 'Locked' : 'Mouselook';
      applySolidSurface(mlookBtn, locked ? '#316ac5' : '#f4f2e8');
      mlookBtn.style.color = locked ? '#ffffff' : '#0f172a';
      if (!locked) heldMask &= ~DoomInputBit.Fire;
    };
    window.addEventListener('mousemove', onWinMouseMove);
    window.addEventListener('mouseup', onWinMouseUp);
    window.addEventListener('resize', syncResponsiveDeck);
    pointerEl.addEventListener('wheel', onStageWheel, { passive: false });
    if (typeof document !== 'undefined') {
      document.addEventListener('pointerlockchange', onPointerLockChange);
    }

    onTouch(pointerEl, 'touchstart', ev => {
      if (activeTouchId !== null || isInteractiveChild(ev.target) || ev.changedTouches.length === 0) return;
      ev.preventDefault();
      const t = ev.changedTouches[0];
      activeTouchId = t.identifier;
      movedPx = 0;
      lastClientX = t.clientX;
    });
    onTouch(pointerEl, 'touchmove', ev => {
      if (activeTouchId === null) return;
      const t = findTouch(ev.changedTouches, activeTouchId);
      if (!t) return;
      ev.preventDefault();
      const dx = t.clientX - lastClientX;
      lastClientX = t.clientX;
      movedPx += Math.abs(dx);
      pendingTurnQ4 += Math.round(dx * MOUSE_TURN_SENSITIVITY_Q4);
    });
    const endTouch = (ev: TouchEvent, fireIfTap: boolean): void => {
      if (activeTouchId === null || !findTouch(ev.changedTouches, activeTouchId)) return;
      ev.preventDefault();
      activeTouchId = null;
      if (fireIfTap && movedPx <= DRAG_CLICK_THRESHOLD_PX) pulseMask |= DoomInputBit.Fire;
    };
    onTouch(pointerEl, 'touchend', ev => endTouch(ev, true));
    onTouch(pointerEl, 'touchcancel', ev => endTouch(ev, false));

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
      if (e.key === 'Tab' || e.key === 'm' || e.key === 'M') {
        e.preventDefault();
        toggleMinimap();
        return;
      }
      if (e.key === 'p' || e.key === 'P') {
        e.preventDefault();
        setPaused(!paused);
        return;
      }
      if (paused) return;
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
        // Latch tap into pulseMask so synchronous keydown+keyup in bare-metal Servo
        // (or sub-frame browser taps) always execute at least one simulation tick.
        pulseMask |= bit;
      }
    };

    const onKeyUp = (e: KeyboardEvent): void => {
      const bit = eventToBit(e);
      if (bit !== 0) heldMask &= ~bit;
    };

    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    window.addEventListener('blur', resetInputs);

    const stepOneFrame = (extraMask: number = 0, extraTurnQ4: number = 0, countLiveFps: boolean = false): DoomSnapshot => {
      const frameMask = heldMask | pulseMask | extraMask;
      pulseMask = 0;
      const turn = pendingTurnQ4 + extraTurnQ4;
      pendingTurnQ4 = 0;
      dex.doom_tick(frameMask, turn);
      dex.doom_render();
      const sfx = dex.doom_clear_sfx();
      if (sfxEnabled && sfx !== 0) playDomSfxMask(sfx);
      syncHudAndBlit();
      if (countLiveFps) {
        liveFramesInSec++;
        const now = Date.now();
        if (now - fpsWindowStart >= 1000) {
          lastLiveFps = Math.max(1, Math.round((liveFramesInSec * 1000) / Math.max(1, now - fpsWindowStart)));
          liveFramesInSec = 0;
          fpsWindowStart = now;
          if (fpsEl) fpsEl.textContent = `${lastLiveFps} FPS`;
        }
      }
      return getSnapshot();
    };

    const timerId = window.setInterval(() => {
      const now = Date.now();
      const dt = Math.max(0, Math.min(DOOM_MAX_ACCUM_MS, now - lastTickWallMs));
      lastTickWallMs = now;
      if (!isWindowActive() || paused) {
        accumMs = 0;
        return;
      }
      accumMs = Math.min(DOOM_MAX_ACCUM_MS, accumMs + dt);
      let steps = 0;
      let mergedSfx = 0;
      while (accumMs >= DOOM_TICK_INTERVAL_MS && steps < DOOM_MAX_SUBSTEPS) {
        accumMs -= DOOM_TICK_INTERVAL_MS;
        const mask = heldMask | pulseMask;
        pulseMask = 0;
        const turn = pendingTurnQ4;
        pendingTurnQ4 = 0;
        dex.doom_tick(mask, turn);
        mergedSfx |= dex.doom_clear_sfx();
        steps++;
      }
      if (steps > 0) {
        dex.doom_render();
        if (sfxEnabled && mergedSfx !== 0) playDomSfxMask(mergedSfx);
        syncHudAndBlit();
        liveFramesInSec++;
        if (now - fpsWindowStart >= 1000) {
          lastLiveFps = Math.max(1, Math.round((liveFramesInSec * 1000) / Math.max(1, now - fpsWindowStart)));
          liveFramesInSec = 0;
          fpsWindowStart = now;
          if (fpsEl) fpsEl.textContent = `${lastLiveFps} FPS`;
        }
      }
    }, DOOM_TICK_INTERVAL_MS);

    (window as unknown as Record<string, unknown>).__hros_doom_debug = {
      getSnapshot,
      stepOneFrame: (mask: number = 0, turn: number = 0) => stepOneFrame(mask, turn, false),
      startLevel,
      getWasmBytes: () => engine.byteLength,
      isUsingRealHrWasm: () => true,
      getTile: (tx: number, ty: number) =>
        getMem32()[(MEM_MAP_BASE + ((ty * DOOM_MAP_SIZE + tx) << 2)) >> 2],
      getSeen: (tx: number, ty: number) =>
        getMem32()[(MEM_SEEN_BASE + ((ty * DOOM_MAP_SIZE + tx) << 2)) >> 2],
      getDoorOpen: (tx: number, ty: number) =>
        getMem32()[(MEM_DOOR_BASE + ((ty * DOOM_MAP_SIZE + tx) << 2)) >> 2] & 511,
      setGodMode: (on: boolean) => {
        getMem32()[(MEM_STATE_BASE + 112) >> 2] = on ? 1 : 0;
      },
      getEnemy: (idx: number) => {
        if (idx < 0 || idx >= DOOM_MAX_ENEMIES) {
          return { active: 0, kind: 0, x: 0, y: 0, hp: 0, state: 0 };
        }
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
        if (idx < 0 || idx >= DOOM_MAX_ITEMS) {
          return { active: 0, kind: 0, x: 0, y: 0 };
        }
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
        if (isPointerLocked() && document.exitPointerLock) document.exitPointerLock();
        window.removeEventListener('mousemove', onWinMouseMove);
        window.removeEventListener('mouseup', onWinMouseUp);
        window.removeEventListener('resize', syncResponsiveDeck);
        window.removeEventListener('keydown', onKeyDown);
        window.removeEventListener('keyup', onKeyUp);
        window.removeEventListener('blur', resetInputs);
        pointerEl.removeEventListener('wheel', onStageWheel);
        if (typeof document !== 'undefined') {
          document.removeEventListener('pointerlockchange', onPointerLockChange);
        }
        for (const fn of touchCleanups) fn();
        resetInputs();
        BOUND_DOM_ELEMENTS.delete(body);
      });
    }
  }
}

export const DoomApp: AppDefinition = {
  id: AppId.Doom,
  name: 'DOM',
  subtitle: 'Retro 2.5D Raycaster',
  category: 'Games',
  binaryPath: '/bin/hr_doom.elf',
  iconSvg: SVG_ICONS.doom,
  windowIconSvg: SVG_ICONS.doom,
  iconBg: '#7f1d1d',
  iconGlow: '#ef4444',
  defaultWidth: 580,
  defaultHeight: 444,
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: 'DOM',
  desktopShortcut: true,
  desktopShortcutLabel: 'DOM',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #7f1d1d; border: 2px solid #fca5a5; border-top: 4px solid #facc15;"><span style="color:#fef08a;font-family:DejaVu Sans Mono,monospace;font-size:9.5px;font-weight:bold;letter-spacing:0.5px;">DOM</span><span style="display:none;">${SVG_ICONS.doom}</span></div>`,
  cliAliases: ['dom', 'doom', 'hr-dom', 'hr-doom', 'hr_doom', 'hr_doom.elf', 'raycaster'],
  renderStaticHtml: () => renderDoomHtml(),
  bindControls: (_winEl: HTMLElement, bodyEl: HTMLElement, wm: WindowManagerInterface) =>
    bindDoomControls(bodyEl, wm),
  launch: (wm: WindowManagerInterface) => {
    const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
    const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
    const winW = vw >= 900 ? 640 : 560;
    const winH = vh >= 700 ? 488 : 432;
    wm.openWindow({
      id: AppId.Doom,
      appId: AppId.Doom,
      binaryPath: '/bin/hr_doom.elf',
      title: 'DOM — Retro Raycaster',
      iconSvg: SVG_ICONS.doom,
      iconBg: 'transparent',
      width: winW,
      height: winH,
      x: Math.max(84, Math.round((vw - winW) * 0.45)),
      y: Math.max(24, Math.round((vh - 36 - winH) * 0.35)),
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
