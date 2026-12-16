/**
 * DOM — Thin Cobalt Web Shell Host for the Native HR-Lang Raycasting Engine
 * =========================================================================
 * 100% of game state, trig LUT, DDA raycasting, procedural 16x16 wall texturing,
 * auto-closing sliding & keycard-locked doors, fog-of-war automap, Z-buffered
 * billboards, 3 weapons + emergency reserve, explosive barrel chains, knockback,
 * camera shake, 4 enemy archetypes (incl. Cyber-Baron boss), secret push-walls,
 * and 5 distinct campaign sectors (`E1M1`..`E1M5`) run inside real WebAssembly compiled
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
} from '../core/types';
import { applySolidSurface, isStandardRgbBrowser, solidifyDomSurfaces } from '../core/surface';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';
import { SVG_ICONS } from '../ui/icons';
import { openFileInEditor } from './editor';
import {
  DOOM_BUNDLE_HR_PATH,
  DOOM_EXFAT_HR_FILES,
  DoomSnapshot,
  decodeEmbeddedDomSource,
  instantiateDomWasm,
  playDomSfxMask,
} from './doom_sfx';

const EMBEDDED_DOOM_ENGINE_WASM_B64 = '__HROS_DOOM_ENGINE_WASM_B64__';
const EMBEDDED_DOOM_ENGINE_HR_SRC_B64 = '__HROS_DOOM_ENGINE_HR_SRC_B64__';

import {
  DOM_CAMPAIGN_SECTORS,
  DOM_DIFFICULTY_LABELS,
  DOM_HUD_SVGS,
  DOM_MESSAGES,
  DOOM_FB_HEIGHT,
  DOOM_FB_WIDTH,
  DOOM_MAP_SIZE,
  DOOM_MAX_ENEMIES,
  DOOM_MAX_ITEMS,
  DomOverlayKind,
  DoomDifficulty,
  DoomGameMode,
  DoomInputBit,
  DoomStateOffset,
  DoomTallyStats,
  DoomWasmExports,
  MEM_DOOR_BASE,
  MEM_ENEMIES_BASE,
  MEM_FB_BASE,
  MEM_ITEMS_BASE,
  MEM_MAP_BASE,
  MEM_SEEN_BASE,
  MEM_STATE_BASE,
  computeMinimapDigest,
  doomKeyEventToInputBit,
  drawMarineFace,
  formatParSeconds,
  renderDomDeadOverlayHtml,
  renderDomDesktopBadgeHtml,
  renderDomIntermissionOverlayHtml,
  renderDomKeyBadgesHtml,
  renderDomObjectiveSvgStripHtml,
  renderDomPausedOverlayHtml,
  renderDomStoryDossierHtml,
  renderDomTitleOverlayHtml,
  renderDomVictoryOverlayHtml,
  renderDoomHtml,
  renderMinimapFromWasm,
} from './doom_hud';
export { DoomDifficulty, DoomGameMode, DoomInputBit, renderDoomHtml };

const DOOM_TICK_INTERVAL_MS = 33;
const DOOM_MAX_ACCUM_MS = 198;
const DOOM_MAX_SUBSTEPS = 6;
const MOUSE_TURN_SENSITIVITY_Q4 = 9;
const POINTER_LOCK_SENSITIVITY_Q4 = 6;
const DRAG_CLICK_THRESHOLD_PX = 5;
const PORTRAIT_DECK_MAX_VIEWPORT_W = 700;

function formatSectorTime(lvlTicks: number): string {
  return formatParSeconds(Math.floor((lvlTicks * DOOM_TICK_INTERVAL_MS) / 1000));
}

export function bindDoomControls(body: HTMLElement, wm?: WindowManagerInterface): void {
  if (BOUND_DOM_ELEMENTS.has(body)) return;
  BOUND_DOM_ELEMENTS.add(body);

  const canvas = body.querySelector('#doom-canvas') as HTMLCanvasElement | null;
  const minimap = body.querySelector('#doom-minimap') as HTMLCanvasElement | null;
  const stage = body.querySelector('#doom-stage') as HTMLElement | null;
  const viewport = body.querySelector('#doom-viewport') as HTMLElement | null;
  const hudBar = body.querySelector('#doom-hud-bar') as HTMLElement | null;
  const touchDeck = body.querySelector('#doom-touch-deck') as HTMLElement | null;
  const desktopPads = body.querySelector('#doom-desktop-pads') as HTMLElement | null;
  const keyHint = body.querySelector('#doom-key-hint') as HTMLElement | null;
  const msgEl = body.querySelector('#doom-msg-banner') as HTMLElement | null;
  const objStripEl = body.querySelector('#doom-obj-strip') as HTMLElement | null;
  const overlay = body.querySelector('#doom-overlay') as HTMLElement | null;
  const levelSel = body.querySelector('#doom-level-select') as HTMLSelectElement | null;
  const newBtn = body.querySelector('#doom-btn-new') as HTMLElement | null;
  const storyBtn = body.querySelector('#doom-btn-story') as HTMLElement | null;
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
    engine = instantiateDomWasm(EMBEDDED_DOOM_ENGINE_WASM_B64);
  } catch (err) {
    if (stage) {
      stage.innerHTML = `<div style="padding:16px;color:#fecaca;font-family:monospace;font-size:11px;">[DOM ERROR] ${escapeHtml(String(err))}</div>`;
    }
    return;
  }

  const dex = engine.exports;

  const faceCv = body.querySelector('#doom-hud-face-cv') as HTMLCanvasElement | null;
  const ctx2d = canvas?.getContext('2d', { alpha: false }) || canvas?.getContext('2d') || null;
  const miniCtx = minimap?.getContext('2d', { alpha: false }) || minimap?.getContext('2d') || null;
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
  let activeOverlay: DomOverlayKind = DomOverlayKind.Title;
  let selectedDifficulty: DoomDifficulty = DoomDifficulty.Marine;
  let lastFaceKey = -1;
  let lastOverlayRenderKey = '';
  let lastObjKey = -1;
  let lastAmmo = Number.NaN;
  let lastHp = Number.NaN;
  let lastArmor = Number.NaN;
  let lastKeysMask = -1;
  let autoAdvanceTimer: ReturnType<typeof setTimeout> | null = null;
  let lastKills = -1;
  let lastTotalEnemies = -1;
  let lastLevelVal = -1;
  let lastScore = Number.NaN;
  let lastWeapon = Number.NaN;
  let lastWeaponsOwned = Number.NaN;
  let lastMsgId = Number.NaN;
  let lastMinimapVisible: boolean | null = null;
  let lastMsgVisible: boolean | null = null;
  let lastOverlayVisibleKind: DomOverlayKind = DomOverlayKind.None;
  let lastMinimapDigest = Number.NaN;
  let liveFramesInSec = 0;
  let fpsWindowStart = Date.now();
  let lastLiveFps = 30;
  let lastTickWallMs = Date.now();
  let accumMs = 0;
  const syncSkillBadge = (): void => {
    if (badgeEl) badgeEl.textContent = (DOM_DIFFICULTY_LABELS[selectedDifficulty] || 'Marine').toUpperCase();
  };
  syncSkillBadge();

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
    const overlayActive = activeOverlay !== DomOverlayKind.None;
    if (touchDeck) {
      touchDeck.style.display = isPortraitTouch ? 'flex' : 'none';
      touchDeck.style.flex = isPortraitTouch && !overlayActive ? '1 1 auto' : '0 0 auto';
    }
    if (stage) {
      stage.style.flex = isPortraitTouch && !overlayActive ? '0 0 auto' : '1 1 auto';
      stage.style.aspectRatio = isPortraitTouch && !overlayActive ? '320 / 192' : '';
    }
    if (viewport) {
      viewport.style.width = isPortraitTouch ? '100%' : 'auto';
      viewport.style.height = isPortraitTouch && overlayActive ? 'auto' : '100%';
    }
    if (minimap) {
      const mSz = isPortraitTouch ? '80px' : '112px';
      minimap.style.width = mSz;
      minimap.style.height = mSz;
    }
    if (msgEl) {
      msgEl.style.maxWidth = isPortraitTouch ? 'calc(100% - 94px)' : 'calc(100% - 130px)';
      msgEl.style.fontSize = isPortraitTouch ? '8.5px' : '9.5px';
    }
    if (hudBar) {
      hudBar.style.display = isPortraitTouch ? 'grid' : 'flex';
      hudBar.style.gridTemplateColumns = isPortraitTouch ? '1.35fr 1fr 0.85fr 1fr' : '';
      hudBar.style.gap = isPortraitTouch ? '3px' : '4px';
    }
    if (fpsEl) fpsEl.style.marginRight = isPortraitTouch ? '18px' : '10px';
    if (desktopPads) desktopPads.style.display = isPortraitTouch ? 'none' : 'flex';
    if (keyHint) {
      keyHint.textContent = isPortraitTouch
        ? 'Drag: Turn • Tap: Fire'
        : 'WASD • ←/→/Drag • Space • E';
    }
    if (badgeEl) badgeEl.style.display = vw < 430 ? 'none' : 'inline';
    if (mlookBtn && supportsPointerLock) mlookBtn.style.display = isPortraitTouch ? 'none' : 'inline-flex';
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
      itemsGot: rd(DoomStateOffset.ItemsGot),
      itemsTotal: rd(DoomStateOffset.ItemsTotal),
      secretsGot: rd(DoomStateOffset.SecretsGot),
      secretsTotal: rd(DoomStateOffset.SecretsTotal),
      difficulty: rd(DoomStateOffset.Difficulty) as DoomDifficulty,
      level: rd(DoomStateOffset.Level),
      mode: rd(DoomStateOffset.Mode) as DoomGameMode,
      overlayKind: activeOverlay,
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
      const kMask = snap.keys & 7;
      if (kMask !== lastKeysMask) {
        lastKeysMask = kMask;
        keyEl.innerHTML = renderDomKeyBadgesHtml(kMask);
      }
    }
    if (killsEl && (snap.kills !== lastKills || snap.totalEnemies !== lastTotalEnemies)) {
      lastKills = snap.kills;
      lastTotalEnemies = snap.totalEnemies;
      killsEl.textContent = `${snap.kills}/${snap.totalEnemies}`;
    }
    if (scoreEl && snap.score !== lastScore) {
      lastScore = snap.score;
      scoreEl.textContent = String(snap.score);
    }
    if (levelSel && snap.level !== lastLevelVal) {
      lastLevelVal = snap.level;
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
        el.innerHTML = `<span>${wId}</span>${DOM_HUD_SVGS.weap(wId, active)}`;
      }
    }

    const firing = muzzleT > 0 || hitT > 0;
    const pickupT = m32[(MEM_STATE_BASE + DoomStateOffset.PickupT) >> 2];
    const glanceBucket = (snap.ticks >> 5) & 3;
    const glanceDir = glanceBucket === 1 ? -1 : glanceBucket === 3 ? 1 : 0;
    const hpTier = snap.hp <= 25 ? 0 : snap.hp <= 60 ? 1 : 2;
    const faceKey =
      hpTier |
      ((painT > 0 ? 1 : 0) << 2) |
      ((firing ? 1 : 0) << 3) |
      ((pickupT > 0 ? 1 : 0) << 4) |
      (((glanceDir + 1) & 3) << 5) |
      ((snap.mode & 7) << 7);
    if (faceKey !== lastFaceKey) {
      lastFaceKey = faceKey;
      if (faceEl) {
        faceEl.dataset.faceState = `${hpTier}:${painT > 0 ? 1 : 0}:${firing ? 1 : 0}:${pickupT > 0 ? 1 : 0}:${glanceDir}:${snap.mode}`;
      }
      if (faceCtx) drawMarineFace(faceCtx, snap.hp, painT, firing, snap.mode, pickupT, glanceDir);
    }

    const desiredOverlay =
      snap.mode === DoomGameMode.LevelClear
        ? DomOverlayKind.Intermission
        : snap.mode === DoomGameMode.Victory
        ? DomOverlayKind.Victory
        : snap.mode === DoomGameMode.Dead
        ? DomOverlayKind.Dead
        : activeOverlay === DomOverlayKind.Title || activeOverlay === DomOverlayKind.Story
        ? activeOverlay
        : paused
        ? DomOverlayKind.Paused
        : DomOverlayKind.None;

    if (desiredOverlay !== activeOverlay) {
      if (autoAdvanceTimer !== null) {
        clearTimeout(autoAdvanceTimer);
        autoAdvanceTimer = null;
      }
      activeOverlay = desiredOverlay;
      syncResponsiveDeck();
      if (desiredOverlay === DomOverlayKind.Intermission) {
        autoAdvanceTimer = setTimeout(() => {
          autoAdvanceTimer = null;
          if (activeOverlay === DomOverlayKind.Intermission && (readSt(DoomStateOffset.Mode) as DoomGameMode) === DoomGameMode.LevelClear) {
            triggerNextLevel();
          }
        }, 1600);
      }
    }
    const gameplayHudVisible = activeOverlay === DomOverlayKind.None && snap.mode === DoomGameMode.Playing;
    const wantMinimap = gameplayHudVisible && minimapOpen;
    if (minimap && wantMinimap !== lastMinimapVisible) {
      lastMinimapVisible = wantMinimap;
      minimap.style.display = wantMinimap ? 'block' : 'none';
    }
    if (msgEl) {
      let wantMsg = false;
      if (gameplayHudVisible) {
        if (snap.msgId !== lastMsgId) {
          lastMsgId = snap.msgId;
          msgEl.textContent = DOM_MESSAGES[snap.msgId] || '';
        }
        wantMsg = Boolean(DOM_MESSAGES[snap.msgId]);
      }
      if (wantMsg !== lastMsgVisible) {
        lastMsgVisible = wantMsg;
        msgEl.style.display = wantMsg ? 'block' : 'none';
      }
    }
    if (objStripEl) {
      const kMask = snap.keys & 7;
      const objKey =
        (gameplayHudVisible ? 1 : 0) |
        ((snap.level & 15) << 1) |
        (kMask << 5) |
        ((snap.secretsGot & 31) << 8) |
        ((snap.secretsTotal & 31) << 13);
      if (objKey !== lastObjKey) {
        lastObjKey = objKey;
        if (gameplayHudVisible) {
          objStripEl.innerHTML = renderDomObjectiveSvgStripHtml(
            snap.level,
            kMask,
            snap.secretsGot,
            snap.secretsTotal
          );
          objStripEl.style.display = 'block';
        } else {
          objStripEl.style.display = 'none';
        }
      }
    }

    if (overlay) {
      if (activeOverlay === DomOverlayKind.None) {
        if (lastOverlayVisibleKind !== DomOverlayKind.None || lastOverlayRenderKey === '') {
          lastOverlayVisibleKind = DomOverlayKind.None;
          lastOverlayRenderKey = 'none';
          overlay.style.display = 'none';
        }
      } else {
        const overlayKey = `${activeOverlay}:${snap.level}:${snap.kills}:${snap.itemsGot}:${snap.secretsGot}:${snap.score}:${selectedDifficulty}:${snap.keys}`;
        if (overlayKey !== lastOverlayRenderKey) {
          lastOverlayVisibleKind = activeOverlay;
          lastOverlayRenderKey = overlayKey;
          renderActiveOverlay(snap);
        }
      }
    }
  };

  const toTallyStats = (snap: DoomSnapshot): DoomTallyStats => ({
    level: snap.level,
    kills: snap.kills,
    totalEnemies: snap.totalEnemies,
    itemsGot: snap.itemsGot,
    itemsTotal: snap.itemsTotal,
    secretsGot: snap.secretsGot,
    secretsTotal: snap.secretsTotal,
    lvlTicks: snap.lvlTicks,
    score: snap.score,
    hasBlueKey: (snap.keys & 1) !== 0,
  });

  const bindOverlayButtons = (): void => {
    if (!overlay) return;
    const actionBtn = overlay.querySelector('#doom-ov-action') as HTMLButtonElement | null;
    if (actionBtn) {
      actionBtn.onclick = () => triggerOverlayPrimaryAction();
    }
    const titleBtn = overlay.querySelector('#doom-ov-title-btn') as HTMLButtonElement | null;
    if (titleBtn) {
      titleBtn.onclick = () => openTitleScreen();
    }
    overlay.querySelectorAll('.doom-diff-btn').forEach(btn => {
      (btn as HTMLElement).onclick = () => {
        const d = parseInt((btn as HTMLElement).getAttribute('data-diff') || '1', 10);
        setDifficulty(d as DoomDifficulty);
      };
    });
    overlay.querySelectorAll('.doom-sector-chip').forEach(btn => {
      (btn as HTMLElement).onclick = () => {
        const lv = parseInt((btn as HTMLElement).getAttribute('data-sector') || '0', 10) || 0;
        startLevel(lv);
      };
    });
  };

  const renderActiveOverlay = (snap: DoomSnapshot): void => {
    if (!overlay) return;
    if (activeOverlay === DomOverlayKind.None) {
      overlay.style.display = 'none';
      return;
    }
    if (isPointerLocked() && document.exitPointerLock) document.exitPointerLock();
    overlay.style.display = 'flex';
    const timeStr = formatSectorTime(snap.lvlTicks);
    const stats = toTallyStats(snap);
    if (activeOverlay === DomOverlayKind.Title) {
      overlay.innerHTML = renderDomTitleOverlayHtml(selectedDifficulty);
    } else if (activeOverlay === DomOverlayKind.Story) {
      overlay.innerHTML = renderDomStoryDossierHtml(stats);
    } else if (activeOverlay === DomOverlayKind.Intermission) {
      overlay.innerHTML = renderDomIntermissionOverlayHtml(stats, timeStr);
    } else if (activeOverlay === DomOverlayKind.Victory) {
      overlay.innerHTML = renderDomVictoryOverlayHtml(stats, timeStr);
    } else if (activeOverlay === DomOverlayKind.Dead) {
      const isTouch =
        typeof window !== 'undefined' &&
        window.innerWidth <= PORTRAIT_DECK_MAX_VIEWPORT_W &&
        window.innerHeight > window.innerWidth;
      overlay.innerHTML = renderDomDeadOverlayHtml(stats, isTouch);
    } else {
      overlay.innerHTML = renderDomPausedOverlayHtml(snap.level);
    }
    bindOverlayButtons();
  };

  const resetInputs = (): void => {
    heldMask = 0;
    pulseMask = 0;
    pendingTurnQ4 = 0;
    dragging = false;
    activeTouchId = null;
    movedPx = 0;
  };

  const setDifficulty = (diff: DoomDifficulty): void => {
    const clamped = Math.max(0, Math.min(2, diff)) as DoomDifficulty;
    selectedDifficulty = clamped;
    if (typeof dex.doom_set_difficulty === 'function') {
      dex.doom_set_difficulty(clamped);
    } else {
      getMem32()[(MEM_STATE_BASE + DoomStateOffset.Difficulty) >> 2] = clamped;
    }
    syncSkillBadge();
    lastOverlayRenderKey = '';
    syncHudAndBlit();
  };

  const openTitleScreen = (): void => {
    paused = false;
    activeOverlay = DomOverlayKind.Title;
    resetInputs();
    lastOverlayRenderKey = '';
    syncResponsiveDeck();
    syncHudAndBlit();
  };

  const toggleStoryDossier = (): void => {
    const curMode = readSt(DoomStateOffset.Mode) as DoomGameMode;
    if (curMode !== DoomGameMode.Playing) return;
    if (activeOverlay === DomOverlayKind.Story) {
      activeOverlay = DomOverlayKind.None;
      paused = false;
    } else {
      activeOverlay = DomOverlayKind.Story;
      paused = false;
      resetInputs();
    }
    lastTickWallMs = Date.now();
    accumMs = 0;
    lastOverlayRenderKey = '';
    syncResponsiveDeck();
    syncHudAndBlit();
  };

  const setPaused = (next: boolean): void => {
    const curMode = readSt(DoomStateOffset.Mode) as DoomGameMode;
    if (curMode !== DoomGameMode.Playing || activeOverlay === DomOverlayKind.Title) {
      paused = false;
      return;
    }
    paused = next;
    activeOverlay = next ? DomOverlayKind.Paused : DomOverlayKind.None;
    resetInputs();
    lastTickWallMs = Date.now();
    accumMs = 0;
    lastOverlayRenderKey = '';
    syncHudAndBlit();
  };

  const startLevel = (lv: number): void => {
    paused = false;
    activeOverlay = DomOverlayKind.None;
    resetInputs();
    lastMinimapDigest = Number.NaN;
    lastOverlayRenderKey = '';
    lastObjKey = -1;
    accumMs = 0;
    lastTickWallMs = Date.now();
    if (typeof dex.doom_set_difficulty === 'function') {
      dex.doom_set_difficulty(selectedDifficulty);
    }
    dex.doom_init(lv);
    dex.doom_render();
    syncResponsiveDeck();
    syncHudAndBlit();
  };

  const triggerNextLevel = (): void => {
    paused = false;
    activeOverlay = DomOverlayKind.None;
    resetInputs();
    lastMinimapDigest = Number.NaN;
    lastOverlayRenderKey = '';
    lastObjKey = -1;
    accumMs = 0;
    lastTickWallMs = Date.now();
    dex.doom_next_level();
    syncResponsiveDeck();
    syncHudAndBlit();
  };

  const triggerOverlayPrimaryAction = (): void => {
    if (activeOverlay === DomOverlayKind.Title) {
      startLevel(0);
      return;
    }
    if (activeOverlay === DomOverlayKind.Story) {
      toggleStoryDossier();
      return;
    }
    if (paused) {
      setPaused(false);
      return;
    }
    const m = readSt(DoomStateOffset.Mode) as DoomGameMode;
    if (m === DoomGameMode.LevelClear) {
      triggerNextLevel();
    } else {
      startLevel(m === DoomGameMode.Victory ? 0 : readSt(DoomStateOffset.Level));
    }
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

  // Boot E1M1 live behind the Campaign Title & Briefing Screen!
  dex.doom_init(0);
  if (typeof dex.doom_set_difficulty === 'function') dex.doom_set_difficulty(selectedDifficulty);
  dex.doom_render();
  activeOverlay = DomOverlayKind.Title;
  syncHudAndBlit();

  if (newBtn) {
    newBtn.onclick = () => {
      openTitleScreen();
      if (typeof newBtn.blur === 'function') newBtn.blur();
    };
  }
  if (storyBtn) {
    storyBtn.onclick = () => {
      toggleStoryDossier();
      if (typeof storyBtn.blur === 'function') storyBtn.blur();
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
        sfxBtn.innerHTML = DOM_HUD_SVGS.tbSound(sfxEnabled);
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
          : decodeEmbeddedDomSource(EMBEDDED_DOOM_ENGINE_HR_SRC_B64);
        if (src.length > 0) {
          EXFAT_SERVICE.writeFile(DOOM_BUNDLE_HR_PATH, src);
          VFS_INSTANCE.writeFile(DOOM_BUNDLE_HR_PATH, src);
        }
      }
      const targetWm = wm || window.__hros_wm;
      if (targetWm && src) openFileInEditor(targetWm, DOOM_BUNDLE_HR_PATH, String(src));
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
    const releaseControlFocus = (): void => {
      if (typeof document !== 'undefined') {
        const ae = document.activeElement as HTMLElement | null;
        if (ae && ae !== document.body && typeof ae.blur === 'function') {
          const tag = (ae.tagName || '').toUpperCase();
          if (tag === 'SELECT' || tag === 'INPUT' || tag === 'BUTTON' || tag === 'TEXTAREA') {
            ae.blur();
          }
        }
      }
      if (typeof window !== 'undefined' && typeof window.focus === 'function') window.focus();
    };
    pointerEl.onmousedown = (ev: MouseEvent) => {
      if (isInteractiveChild(ev.target)) return;
      releaseControlFocus();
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
      mlookBtn.innerHTML = DOM_HUD_SVGS.tbAim(locked);
      if (locked) {
        applySolidSurface(mlookBtn, '#316ac5');
        mlookBtn.style.color = '#ffffff';
      } else {
        mlookBtn.style.backgroundImage = '';
        mlookBtn.style.backgroundColor = '';
        mlookBtn.style.color = '#0f172a';
      }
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

    const isWindowActive = (): boolean => {
      const winEl = body.closest('.window-frame');
      return Boolean(winEl && winEl.classList.contains('active'));
    };

    const onKeyDown = (e: KeyboardEvent): void => {
      if (!isWindowActive() || e.altKey || e.metaKey) return;
      const tgtEl = e.target as HTMLElement | null;
      const tag = (tgtEl?.tagName || '').toUpperCase();
      if (tag === 'SELECT' && tgtEl && body.contains(tgtEl)) {
        if (typeof tgtEl.blur === 'function') tgtEl.blur();
      } else if ((tag === 'INPUT' || tag === 'TEXTAREA') && tgtEl && body.contains(tgtEl)) {
        return;
      } else if ((tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') && tgtEl && !body.contains(tgtEl)) {
        if (typeof tgtEl.blur === 'function') tgtEl.blur();
      }
      if (e.key === 'Tab' || e.key === 'm' || e.key === 'M') {
        e.preventDefault();
        toggleMinimap();
        return;
      }
      if (e.key === 'h' || e.key === 'H') {
        e.preventDefault();
        toggleStoryDossier();
        return;
      }
      if (e.key === 'Escape' && (activeOverlay === DomOverlayKind.Story || paused)) {
        e.preventDefault();
        if (activeOverlay === DomOverlayKind.Story) toggleStoryDossier();
        else setPaused(false);
        return;
      }
      if (e.key === 'p' || e.key === 'P') {
        e.preventDefault();
        setPaused(!paused);
        return;
      }
      if (activeOverlay === DomOverlayKind.Title) {
        if (e.key === 'Enter' || e.key === ' ' || e.code === 'Space') {
          e.preventDefault();
          startLevel(0);
        }
        return;
      }
      if (activeOverlay === DomOverlayKind.Story || paused) return;
      if (e.key === 'r' || e.key === 'R') {
        const curMode = readSt(DoomStateOffset.Mode) as DoomGameMode;
        if (curMode !== DoomGameMode.Playing || e.shiftKey) {
          e.preventDefault();
          startLevel(curMode === DoomGameMode.Victory ? 0 : readSt(DoomStateOffset.Level));
        }
        return;
      }
      if (e.key === 'Enter' || e.key === ' ' || e.code === 'Space') {
        const m = readSt(DoomStateOffset.Mode) as DoomGameMode;
        if (m !== DoomGameMode.Playing) {
          e.preventDefault();
          triggerOverlayPrimaryAction();
          return;
        }
      }
      const bit = doomKeyEventToInputBit(e);
      if (bit !== 0) {
        e.preventDefault();
        heldMask |= bit;
        // Latch tap into pulseMask so synchronous keydown+keyup in bare-metal Servo
        // (or sub-frame browser taps) always execute at least one simulation tick.
        pulseMask |= bit;
      }
    };

    const onKeyUp = (e: KeyboardEvent): void => {
      const bit = doomKeyEventToInputBit(e);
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

    const driveFrame = (now: number): void => {
      const dt = Math.max(0, Math.min(DOOM_MAX_ACCUM_MS, now - lastTickWallMs));
      lastTickWallMs = now;
      if (
        !isWindowActive() ||
        paused ||
        activeOverlay === DomOverlayKind.Title ||
        activeOverlay === DomOverlayKind.Story ||
        (typeof document !== 'undefined' && document.hidden)
      ) {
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
    };

    let stopped = false;
    let rafId: number | null = null;
    let timerId: ReturnType<typeof setInterval> | null = null;
    if (typeof window.requestAnimationFrame === 'function') {
      const onRaf = (): void => {
        if (stopped) return;
        driveFrame(Date.now());
        rafId = window.requestAnimationFrame(onRaf);
      };
      rafId = window.requestAnimationFrame(onRaf);
    } else {
      timerId = window.setInterval(() => driveFrame(Date.now()), DOOM_TICK_INTERVAL_MS);
    }

    (window as unknown as Record<string, unknown>).__hros_doom_debug = {
      getSnapshot,
      stepOneFrame: (mask: number = 0, turn: number = 0) => stepOneFrame(mask, turn, false),
      startLevel,
      triggerNextLevel,
      openTitleScreen,
      toggleStoryDossier,
      setDifficulty,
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
        stopped = true;
        if (autoAdvanceTimer !== null) {
          clearTimeout(autoAdvanceTimer);
          autoAdvanceTimer = null;
        }
        if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
          window.cancelAnimationFrame(rafId);
        }
        if (timerId !== null) window.clearInterval(timerId);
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
  desktopIconBadgeHtml: renderDomDesktopBadgeHtml(SVG_ICONS.doom),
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
