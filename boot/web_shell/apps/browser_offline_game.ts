/**
 * HR-OS CosmoBrowse — Offline Horizon Rover Mini-Game
 * ===================================================
 * Unhinted Easter-egg obstacle-hopper rendered on the network error page.
 * Sits completely idle as a static monochrome horizon illustration until the
 * user presses Space / ArrowUp or taps the canvas.
 */

import { escapeHtml } from '../core/types';
import { isStandardRgbBrowser } from '../core/surface';

export const OFFLINE_GAME_WIDTH = 460;
export const OFFLINE_GAME_HEIGHT = 104;
export const OFFLINE_GROUND_Y = 86;
export const ROVER_X = 38;
export const ROVER_WIDTH = 22;
export const ROVER_STAND_HEIGHT = 18;
export const ROVER_CROUCH_HEIGHT = 11;

const JUMP_VELOCITY = -7.6;
const FAST_DROP_ACCEL = 1.15;
const GRAVITY = 0.46;
const INITIAL_SCROLL_SPEED = 4.2;
const MAX_SCROLL_SPEED = 9.6;
const SPEED_RAMP_PER_TICK = 0.0022;
const TICK_INTERVAL_MS = 33;

export type ObstacleKind = 'spire' | 'boulder' | 'drone';

export interface OfflineObstacle {
  x: number;
  width: number;
  height: number;
  yOffset: number;
  kind: ObstacleKind;
}

export interface OfflineRoverState {
  phase: 'idle' | 'running' | 'crashed';
  roverY: number;
  velocityY: number;
  crouching: boolean;
  speed: number;
  distanceTicks: number;
  score: number;
  highScore: number;
  spawnCooldown: number;
  rngState: number;
  obstacles: OfflineObstacle[];
}

const GATEWAY_LOCAL_URL_RE =
  /^https?:\/\/(?:10\.0\.2\.2|127\.0\.0\.1|localhost)(?::\d+)?\/([^?#]*)(?:[?#].*)?$/i;
const SAFE_EXTERNAL_HTTP_URL_RE = /^https?:\/\/[^\s<>"'`]+$/i;

export function isGatewayLocalHostUrl(url: string): boolean {
  return GATEWAY_LOCAL_URL_RE.test(url);
}

/**
 * Renders an honest host-browser CORS notice and safe external-tab link when a live public
 * HTTP(S) page is blocked by the user's host browser in Web/WASM mode.
 */
export function renderWebCorsHintHtml(url: string): string {
  const trimmed = String(url || '').trim();
  if (!SAFE_EXTERNAL_HTTP_URL_RE.test(trimmed) || isGatewayLocalHostUrl(trimmed)) return '';
  const isHostBrowser = typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser();
  const isNativeServo = typeof window !== 'undefined' && window.__hros_native_webview_host === true;
  if (!isHostBrowser || isNativeServo) return '';
  const safeHref = escapeHtml(trimmed);
  return (
    `<div class="net-err-cors-box" style="margin:8px 0;padding:8px 10px;background:#eff6ff;border:1px solid #93c5fd;color:#1e3a8a;font-size:11px;line-height:1.45;">` +
      `<div style="font-weight:bold;margin-bottom:3px;">Web/WASM Mode: Host Browser CORS Restriction</div>` +
      `<div>CosmoBrowse fetches real servers via <code>fetch()</code> — external pages are never hardcoded. Sites sending <code>Access-Control-Allow-Origin: *</code> (e.g. <b>servo.org</b>, Open-Meteo) load directly; others are blocked by your host browser. Bare-metal HR-OS (QEMU / AArch64) connects directly over TCP + TLS 1.3.</div>` +
      `<div style="margin-top:6px;"><a class="net-err-external-link" href="${safeHref}" target="_blank" rel="noopener noreferrer" style="display:inline-block;background:#245edb;color:#ffffff;text-decoration:none;font-weight:bold;padding:3px 10px;border:1px solid #003c74;font-size:11px;">Open in Host Browser Tab &#8599;</a></div>` +
    `</div>`
  );
}

function nextXorShift32(state: OfflineRoverState): number {
  let x = state.rngState | 0;
  if (x === 0) x = 0x6d2b79f5;
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  state.rngState = x >>> 0;
  return state.rngState;
}

export function createOfflineRoverState(seed: number = 0x51f15e): OfflineRoverState {
  return {
    phase: 'idle',
    roverY: 0,
    velocityY: 0,
    crouching: false,
    speed: INITIAL_SCROLL_SPEED,
    distanceTicks: 0,
    score: 0,
    highScore: 0,
    spawnCooldown: 42,
    rngState: (seed >>> 0) || 0x51f15e,
    obstacles: [],
  };
}

export function triggerOfflineRoverJump(state: OfflineRoverState): void {
  if (state.phase === 'idle' || state.phase === 'crashed') {
    const prevHigh = state.highScore;
    const nextSeed = (state.rngState + 0x9e3779b9) >>> 0;
    state.phase = 'running';
    state.roverY = 0;
    state.velocityY = JUMP_VELOCITY;
    state.crouching = false;
    state.speed = INITIAL_SCROLL_SPEED;
    state.distanceTicks = 0;
    state.score = 0;
    state.highScore = prevHigh;
    state.spawnCooldown = 36;
    state.rngState = nextSeed || 0x51f15e;
    state.obstacles = [];
    return;
  }
  if (state.roverY <= 0.01) {
    state.crouching = false;
    state.velocityY = JUMP_VELOCITY;
  }
}

export function setOfflineRoverCrouch(state: OfflineRoverState, active: boolean): void {
  if (state.phase !== 'running') return;
  state.crouching = active;
  if (active && state.roverY > 0) {
    state.velocityY += FAST_DROP_ACCEL;
  }
}

export function stepOfflineRoverFrame(state: OfflineRoverState): void {
  if (state.phase !== 'running') return;

  state.distanceTicks += 1;
  state.score = Math.floor(state.distanceTicks / 3);
  if (state.score > state.highScore) {
    state.highScore = state.score;
  }
  state.speed = Math.min(MAX_SCROLL_SPEED, state.speed + SPEED_RAMP_PER_TICK);

  if (state.roverY > 0 || state.velocityY < 0) {
    state.roverY = Math.max(0, state.roverY - state.velocityY);
    state.velocityY += state.crouching ? GRAVITY + FAST_DROP_ACCEL * 0.35 : GRAVITY;
    if (state.roverY <= 0) {
      state.roverY = 0;
      state.velocityY = 0;
    }
  }

  for (const obs of state.obstacles) {
    obs.x -= state.speed;
  }
  state.obstacles = state.obstacles.filter(obs => obs.x + obs.width > -12);

  state.spawnCooldown -= 1;
  if (state.spawnCooldown <= 0) {
    const roll = nextXorShift32(state) % 100;
    let kind: ObstacleKind = 'spire';
    let width = 12;
    let height = 22;
    let yOffset = 0;
    if (roll >= 72 && state.score >= 25) {
      kind = 'drone';
      width = 18;
      height = 10;
      yOffset = 15;
    } else if (roll >= 38) {
      kind = 'boulder';
      width = 18;
      height = 15;
    }
    state.obstacles.push({
      x: OFFLINE_GAME_WIDTH + 8,
      width,
      height,
      yOffset,
      kind,
    });
    const gapJitter = nextXorShift32(state) % 28;
    state.spawnCooldown = Math.max(26, Math.floor(54 - state.speed * 2.2) + gapJitter);
  }

  const roverH = state.crouching && state.roverY <= 0.5 ? ROVER_CROUCH_HEIGHT : ROVER_STAND_HEIGHT;
  const roverLeft = ROVER_X + 3;
  const roverRight = ROVER_X + ROVER_WIDTH - 3;
  const roverBottom = OFFLINE_GROUND_Y - state.roverY;
  const roverTop = roverBottom - roverH + 2;

  for (const obs of state.obstacles) {
    const obsLeft = obs.x + 2;
    const obsRight = obs.x + obs.width - 2;
    const obsBottom = OFFLINE_GROUND_Y - obs.yOffset;
    const obsTop = obsBottom - obs.height + 2;
    if (roverRight > obsLeft && roverLeft < obsRight && roverBottom > obsTop && roverTop < obsBottom) {
      state.phase = 'crashed';
      break;
    }
  }
}

function drawOfflineRoverScene(ctx: CanvasRenderingContext2D, state: OfflineRoverState): void {
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, OFFLINE_GAME_WIDTH, OFFLINE_GAME_HEIGHT);

  ctx.fillStyle = '#cbd5e1';
  const scrollPx = Math.floor(state.distanceTicks * state.speed);
  for (let i = 0; i < 9; i++) {
    const sx = ((i * 59 - (scrollPx >> 2)) % OFFLINE_GAME_WIDTH + OFFLINE_GAME_WIDTH) % OFFLINE_GAME_WIDTH;
    const sy = 14 + ((i * 19) % 44);
    ctx.fillRect(sx, sy, 2, 2);
  }

  ctx.fillStyle = '#64748b';
  ctx.fillRect(0, OFFLINE_GROUND_Y, OFFLINE_GAME_WIDTH, 1);
  for (let gx = -(scrollPx % 24); gx < OFFLINE_GAME_WIDTH; gx += 24) {
    ctx.fillStyle = '#94a3b8';
    ctx.fillRect(gx, OFFLINE_GROUND_Y + 4, 8, 1);
    ctx.fillRect(gx + 13, OFFLINE_GROUND_Y + 8, 4, 1);
  }

  if (state.phase === 'idle') {
    ctx.fillStyle = '#94a3b8';
    ctx.fillRect(218, OFFLINE_GROUND_Y - 12, 10, 12);
    ctx.fillRect(344, OFFLINE_GROUND_Y - 18, 12, 18);
  } else {
    for (const obs of state.obstacles) {
      const oy = Math.round(OFFLINE_GROUND_Y - obs.yOffset - obs.height);
      const ox = Math.round(obs.x);
      ctx.fillStyle = obs.kind === 'drone' ? '#0284c7' : '#334155';
      ctx.fillRect(ox, oy, obs.width, obs.height);
      if (obs.kind === 'spire') {
        ctx.fillRect(ox + 3, oy - 3, Math.max(2, obs.width - 6), 3);
      } else if (obs.kind === 'drone') {
        ctx.fillStyle = '#bae6fd';
        ctx.fillRect(ox + 3, oy + 3, obs.width - 6, 3);
      }
    }
  }

  const roverH = state.crouching && state.roverY <= 0.5 ? ROVER_CROUCH_HEIGHT : ROVER_STAND_HEIGHT;
  const ry = Math.round(OFFLINE_GROUND_Y - state.roverY - roverH);
  ctx.fillStyle = state.phase === 'crashed' ? '#dc2626' : '#1e3a8a';
  ctx.fillRect(ROVER_X, ry + 3, ROVER_WIDTH, roverH - 6);
  ctx.fillStyle = '#0284c7';
  ctx.fillRect(ROVER_X + 5, ry, ROVER_WIDTH - 9, 4);
  ctx.fillStyle = '#e0f2fe';
  ctx.fillRect(ROVER_X + ROVER_WIDTH - 7, ry + 5, 4, 3);

  const wheelPhase = state.phase === 'running' ? (state.distanceTicks >> 1) & 1 : 0;
  ctx.fillStyle = '#0f172a';
  ctx.fillRect(ROVER_X + 3 + wheelPhase, ry + roverH - 3, 5, 3);
  ctx.fillRect(ROVER_X + ROVER_WIDTH - 8 - wheelPhase, ry + roverH - 3, 5, 3);

  if (state.phase !== 'idle') {
    ctx.fillStyle = '#475569';
    ctx.font = "11px 'DejaVu Sans Mono', monospace";
    const pad5 = (n: number): string => String(Math.min(99999, Math.max(0, n))).padStart(5, '0');
    const scoreLabel = state.highScore > 0 ? `HI ${pad5(state.highScore)}  ${pad5(state.score)}` : pad5(state.score);
    ctx.fillText(scoreLabel, OFFLINE_GAME_WIDTH - scoreLabel.length * 7 - 10, 16);
  }
}

export function bindOfflineRoverGame(container: HTMLElement | null): () => void {
  if (!container || typeof container.querySelector !== 'function') return () => {};
  const canvas = container.querySelector('.cosmo-offline-canvas') as HTMLCanvasElement | null;
  if (!canvas || typeof canvas.getContext !== 'function') return () => {};
  const ctx = canvas.getContext('2d');
  if (!ctx) return () => {};

  const state = createOfflineRoverState();
  let timerId: ReturnType<typeof setInterval> | null = null;

  const stopLoop = (): void => {
    if (timerId !== null) {
      clearInterval(timerId);
      timerId = null;
    }
  };

  const ensureLoop = (): void => {
    if (timerId !== null) return;
    timerId = setInterval(() => {
      stepOfflineRoverFrame(state);
      drawOfflineRoverScene(ctx, state);
      if (state.phase !== 'running') {
        stopLoop();
      }
    }, TICK_INTERVAL_MS);
  };

  drawOfflineRoverScene(ctx, state);

  const onCanvasActivate = (e: Event): void => {
    e.preventDefault();
    triggerOfflineRoverJump(state);
    drawOfflineRoverScene(ctx, state);
    ensureLoop();
  };

  const onKeyDown = (e: KeyboardEvent): void => {
    const winFrame = typeof canvas.closest === 'function' ? canvas.closest('.window-frame') : null;
    if (winFrame && !winFrame.classList.contains('active')) return;
    const tgt = e.target as HTMLElement | null;
    const tag = (tgt?.tagName || '').toUpperCase();
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if (e.key === ' ' || e.key === 'Spacebar' || e.key === 'ArrowUp') {
      e.preventDefault();
      triggerOfflineRoverJump(state);
      drawOfflineRoverScene(ctx, state);
      ensureLoop();
    } else if (e.key === 'ArrowDown' && state.phase === 'running') {
      e.preventDefault();
      setOfflineRoverCrouch(state, true);
    }
  };

  const onKeyUp = (e: KeyboardEvent): void => {
    if (e.key === 'ArrowDown') {
      setOfflineRoverCrouch(state, false);
    }
  };

  canvas.addEventListener('mousedown', onCanvasActivate);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
  }

  return () => {
    stopLoop();
    if (typeof canvas.removeEventListener === 'function') {
      canvas.removeEventListener('mousedown', onCanvasActivate);
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('keyup', onKeyUp);
    }
  };
}
