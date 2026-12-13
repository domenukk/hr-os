/**
 * DOM — Layered Retro Synth WebAudio SFX Engine
 * ==============================================
 * Synthesizes punchy 1993-style retro FPS sound effects (filtered noise crack,
 * pitch-swept sub thump, dual-detuned plasma zap, metallic blast door sweep,
 * and retro pickup/exit arpeggios) with a single lazily cached noise buffer
 * and graceful silent fallback on bare-metal Servo hosts without AudioContext.
 */

import { AUDIO_ENGINE } from '../core/audio';
import { HR_HOST_SDK } from '../core/hr_host_sdk';
import {
  DoomDifficulty,
  DoomGameMode,
  DoomWasmExports,
  decodeBase64WasmBytes,
} from './doom_hud';

export const DOOM_EXFAT_HR_FILES: readonly string[] = [
  '/mnt/exfat/doom_engine.hr',
  '/mnt/exfat/doom_levels.hr',
  '/mnt/exfat/doom_textures.hr',
  '/mnt/exfat/doom_vfx.hr',
  '/mnt/exfat/doom_sprites.hr',
  '/mnt/exfat/doom_weapons.hr',
  '/mnt/exfat/doom_renderer.hr',
];
export const DOOM_BUNDLE_HR_PATH = '/mnt/exfat/doom_bundle.hr';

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
  readonly itemsGot: number;
  readonly itemsTotal: number;
  readonly secretsGot: number;
  readonly secretsTotal: number;
  readonly difficulty: DoomDifficulty;
  readonly level: number;
  readonly mode: DoomGameMode;
  readonly overlayKind: string;
  readonly ticks: number;
  readonly lvlTicks: number;
  readonly score: number;
  readonly msgId: number;
  readonly aggroArmed: boolean;
  readonly minimapOpen: boolean;
}

export function decodeEmbeddedDomSource(sourceB64: string): string {
  const bytes = decodeBase64WasmBytes(sourceB64);
  if (bytes.byteLength === 0) return '';
  if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

export function instantiateDomWasm(wasmB64: string): { readonly exports: DoomWasmExports; readonly byteLength: number } {
  const bytes = decodeBase64WasmBytes(wasmB64);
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

export enum DomSfxBit {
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
  Secret = 2048,
}

const NOISE_BUFFER_SECS = 0.45;
let sharedCtx: AudioContext | null = null;
let sharedNoise: AudioBuffer | null = null;

function getWaveGainScale(): number {
  if (!AUDIO_ENGINE.isEnabled()) return 0;
  const st = AUDIO_ENGINE.getMixerState();
  if (st.masterMuted || st.waveMuted) return 0;
  return (st.masterVolume / 100) * (st.waveVolume / 100);
}

function getSfxContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  if (!sharedCtx) {
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (!Ctor) return null;
    try {
      sharedCtx = new Ctor();
    } catch (err) {
      console.debug('[DOM] AudioContext unavailable:', err);
      return null;
    }
  }
  if (sharedCtx.state === 'suspended') {
    sharedCtx.resume().catch(err => {
      console.debug('[DOM] AudioContext resume deferred:', err);
    });
  }
  return sharedCtx;
}

function getNoiseBuffer(ctx: AudioContext): AudioBuffer {
  if (sharedNoise && sharedNoise.sampleRate === ctx.sampleRate) {
    return sharedNoise;
  }
  const len = Math.max(128, Math.floor(ctx.sampleRate * NOISE_BUFFER_SECS));
  const buf = ctx.createBuffer(1, len, ctx.sampleRate);
  const data = buf.getChannelData(0);
  let seed = 0x1337beef;
  for (let i = 0; i < len; i++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) | 0;
    data[i] = ((seed >>> 8) / 8388607.5) - 1;
  }
  sharedNoise = buf;
  return buf;
}

function playSweep(
  ctx: AudioContext,
  type: OscillatorType,
  fStart: number,
  fEnd: number,
  durSec: number,
  peak: number,
  delaySec: number = 0
): void {
  const t0 = ctx.currentTime + delaySec;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(Math.max(24, fStart), t0);
  osc.frequency.exponentialRampToValueAtTime(Math.max(24, fEnd), t0 + durSec);
  gain.gain.setValueAtTime(Math.max(0.002, Math.min(0.45, peak)), t0);
  gain.gain.exponentialRampToValueAtTime(0.0001, t0 + durSec);
  osc.connect(gain);
  gain.connect(ctx.destination);
  osc.start(t0);
  osc.stop(t0 + durSec + 0.01);
}

function playNoiseBurst(
  ctx: AudioContext,
  filterType: BiquadFilterType,
  cutoffHz: number,
  q: number,
  durSec: number,
  peak: number,
  delaySec: number = 0
): void {
  const t0 = ctx.currentTime + delaySec;
  const src = ctx.createBufferSource();
  src.buffer = getNoiseBuffer(ctx);
  const filter = ctx.createBiquadFilter();
  filter.type = filterType;
  filter.frequency.setValueAtTime(Math.max(80, cutoffHz), t0);
  filter.Q.setValueAtTime(q, t0);
  const gain = ctx.createGain();
  gain.gain.setValueAtTime(Math.max(0.002, Math.min(0.42, peak)), t0);
  gain.gain.exponentialRampToValueAtTime(0.0001, t0 + durSec);
  src.connect(filter);
  filter.connect(gain);
  gain.connect(ctx.destination);
  src.start(t0);
  src.stop(t0 + durSec + 0.01);
}

export function playDomSfxMask(mask: number): void {
  if (mask === 0) return;
  const scale = getWaveGainScale();
  if (scale <= 0) return;
  // Notify kernel virtio-snd tone channel for bare-metal compatibility.
  if (mask & DomSfxBit.Boom) HR_HOST_SDK.sys.playKernelTone(72, 220, Math.round(210 * scale));
  else if (mask & DomSfxBit.Shotgun) HR_HOST_SDK.sys.playKernelTone(115, 130, Math.round(185 * scale));
  else if (mask & DomSfxBit.Plasma) HR_HOST_SDK.sys.playKernelTone(620, 80, Math.round(135 * scale));
  else if (mask & DomSfxBit.Pistol) HR_HOST_SDK.sys.playKernelTone(210, 75, Math.round(145 * scale));

  const ctx = getSfxContext();
  if (!ctx) return;
  try {
    if (mask & DomSfxBit.Boom) {
      playSweep(ctx, 'sawtooth', 120, 28, 0.34, 0.28 * scale);
      playNoiseBurst(ctx, 'lowpass', 950, 0.9, 0.38, 0.30 * scale);
    } else if (mask & DomSfxBit.Shotgun) {
      playSweep(ctx, 'triangle', 175, 42, 0.16, 0.28 * scale);
      playNoiseBurst(ctx, 'bandpass', 1450, 0.7, 0.17, 0.27 * scale);
      playNoiseBurst(ctx, 'highpass', 2400, 1.2, 0.05, 0.11 * scale, 0.17);
    } else if (mask & DomSfxBit.Plasma) {
      playSweep(ctx, 'sawtooth', 920, 260, 0.09, 0.13 * scale);
      playSweep(ctx, 'square', 1180, 390, 0.07, 0.07 * scale);
    } else if (mask & DomSfxBit.Pistol) {
      playSweep(ctx, 'triangle', 290, 78, 0.08, 0.20 * scale);
      playNoiseBurst(ctx, 'bandpass', 2100, 1.0, 0.07, 0.18 * scale);
    }
    if (mask & DomSfxBit.EnemyDie) {
      playSweep(ctx, 'sawtooth', 210, 58, 0.22, 0.18 * scale);
      playNoiseBurst(ctx, 'lowpass', 720, 1.1, 0.18, 0.14 * scale);
    } else if (mask & DomSfxBit.Hit) {
      playSweep(ctx, 'square', 520, 280, 0.04, 0.09 * scale);
    }
    if (mask & DomSfxBit.Hurt) {
      playSweep(ctx, 'sawtooth', 145, 52, 0.16, 0.21 * scale);
    }
    if (mask & DomSfxBit.Pickup) {
      playSweep(ctx, 'triangle', 587, 587, 0.06, 0.13 * scale, 0);
      playSweep(ctx, 'triangle', 880, 1175, 0.09, 0.14 * scale, 0.05);
    }
    if (mask & DomSfxBit.Door) {
      playSweep(ctx, 'sawtooth', 125, 195, 0.19, 0.12 * scale);
      playNoiseBurst(ctx, 'bandpass', 580, 2.0, 0.18, 0.08 * scale);
    }
    if (mask & DomSfxBit.Locked) {
      playSweep(ctx, 'square', 155, 110, 0.09, 0.13 * scale, 0);
      playSweep(ctx, 'square', 135, 96, 0.09, 0.12 * scale, 0.10);
    }
    if (mask & DomSfxBit.Exit) {
      playSweep(ctx, 'triangle', 523, 523, 0.10, 0.16 * scale, 0);
      playSweep(ctx, 'triangle', 659, 659, 0.10, 0.16 * scale, 0.09);
      playSweep(ctx, 'triangle', 784, 1046, 0.24, 0.18 * scale, 0.18);
    }
    if (mask & DomSfxBit.Secret) {
      playSweep(ctx, 'triangle', 440, 554, 0.09, 0.15 * scale, 0);
      playSweep(ctx, 'triangle', 659, 880, 0.11, 0.16 * scale, 0.08);
      playSweep(ctx, 'sine', 1108, 1318, 0.22, 0.17 * scale, 0.17);
    }
  } catch (err) {
    console.warn('[DOM] SFX playback skipped:', err);
  }
}
