/**
 * HR-OS Audio Engine & Persistent Multi-Channel Mixer
 * ===================================================
 * Offline Web Audio API synthesis of authentic system sound effects with
 * persisted Master, Wave, and SW Synth channel volume/balance/mute state.
 */

import { HR_HOST_SDK } from './hr_host_sdk';
import { hasLiveKernelGateway, isStandardRgbBrowser } from './surface';

export interface AudioMixerState {
  masterVolume: number;
  waveVolume: number;
  synthVolume: number;
  masterBalance: number;
  waveBalance: number;
  synthBalance: number;
  masterMuted: boolean;
  waveMuted: boolean;
  synthMuted: boolean;
}

function clampPercent(val: number, fallback: number): number {
  if (!Number.isFinite(val)) return fallback;
  return Math.max(0, Math.min(100, Math.round(val)));
}

function clampBalance(val: number, fallback: number): number {
  if (!Number.isFinite(val)) return fallback;
  return Math.max(-50, Math.min(50, Math.round(val)));
}

export class AudioEngine {
  private ctx: AudioContext | null = null;
  private enabled: boolean = true;
  private userGestureSeen: boolean = false;
  private gestureListenersBound: boolean = false;
  private mixer: AudioMixerState = {
    masterVolume: 85,
    waveVolume: 90,
    synthVolume: 75,
    masterBalance: 0,
    waveBalance: 0,
    synthBalance: 0,
    masterMuted: false,
    waveMuted: false,
    synthMuted: false,
  };

  private bindGestureUnlock(): void {
    if (this.gestureListenersBound || typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
      return;
    }
    this.gestureListenersBound = true;
    const markActive = (): void => {
      this.userGestureSeen = true;
      if (this.ctx && this.ctx.state === 'suspended') {
        this.ctx.resume().catch((err) => {
          console.debug('[AudioEngine] AudioContext resume deferred:', err);
        });
      }
    };
    window.addEventListener('pointerdown', markActive, { capture: true, once: true, passive: true });
    window.addEventListener('keydown', markActive, { capture: true, once: true, passive: true });
    window.addEventListener('click', markActive, { capture: true, once: true, passive: true });
  }

  private hasUserActivation(): boolean {
    if (this.userGestureSeen) return true;
    if (!isStandardRgbBrowser() || hasLiveKernelGateway()) return true;
    if (typeof navigator !== 'undefined') {
      const nav = navigator as { userActivation?: { hasBeenActive?: boolean; isActive?: boolean } };
      if (nav.userActivation?.hasBeenActive || nav.userActivation?.isActive) {
        this.userGestureSeen = true;
        return true;
      }
    }
    return false;
  }

  private getContext(): AudioContext | null {
    this.bindGestureUnlock();
    if (!this.hasUserActivation()) {
      return null;
    }
    if (!this.ctx && typeof window !== 'undefined') {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;
      if (AudioContextClass) {
        try {
          this.ctx = new AudioContextClass();
        } catch (err) {
          console.debug('[AudioEngine] AudioContext initialization deferred:', err);
          this.ctx = null;
        }
      }
    }
    if (this.ctx && this.ctx.state === 'suspended') {
      this.ctx.resume().catch((err) => {
        console.debug('[AudioEngine] AudioContext resume deferred:', err);
      });
    }
    return this.ctx;
  }

  public setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    this.mixer.masterMuted = !enabled;
  }

  public isEnabled(): boolean {
    return this.enabled && !this.mixer.masterMuted;
  }

  public getMixerState(): AudioMixerState {
    return { ...this.mixer };
  }

  public setMixerState(update: Partial<AudioMixerState>): AudioMixerState {
    if (typeof update.masterVolume === 'number') {
      this.mixer.masterVolume = clampPercent(update.masterVolume, this.mixer.masterVolume);
    }
    if (typeof update.waveVolume === 'number') {
      this.mixer.waveVolume = clampPercent(update.waveVolume, this.mixer.waveVolume);
    }
    if (typeof update.synthVolume === 'number') {
      this.mixer.synthVolume = clampPercent(update.synthVolume, this.mixer.synthVolume);
    }
    if (typeof update.masterBalance === 'number') {
      this.mixer.masterBalance = clampBalance(update.masterBalance, this.mixer.masterBalance);
    }
    if (typeof update.waveBalance === 'number') {
      this.mixer.waveBalance = clampBalance(update.waveBalance, this.mixer.waveBalance);
    }
    if (typeof update.synthBalance === 'number') {
      this.mixer.synthBalance = clampBalance(update.synthBalance, this.mixer.synthBalance);
    }
    if (typeof update.masterMuted === 'boolean') {
      this.mixer.masterMuted = update.masterMuted;
      this.enabled = !update.masterMuted;
    }
    if (typeof update.waveMuted === 'boolean') {
      this.mixer.waveMuted = update.waveMuted;
    }
    if (typeof update.synthMuted === 'boolean') {
      this.mixer.synthMuted = update.synthMuted;
    }
    return this.getMixerState();
  }

  private getChannelScale(channel: 'wave' | 'synth'): number {
    if (this.mixer.masterMuted) return 0;
    const masterGain = this.mixer.masterVolume / 100;
    if (channel === 'wave') {
      return this.mixer.waveMuted ? 0 : masterGain * (this.mixer.waveVolume / 100);
    }
    return this.mixer.synthMuted ? 0 : masterGain * (this.mixer.synthVolume / 100);
  }

  public playTone(freqHz: number, durationMs: number, volume: number = 128): number {
    const scale = this.getChannelScale('wave');
    const scaledVol = Math.round(volume * scale);
    const frames = HR_HOST_SDK.sys.playKernelTone(freqHz, durationMs, scaledVol);
    if (!this.isEnabled() || scale <= 0) return frames;
    const ctx = this.getContext();
    if (!ctx) return frames;
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(Math.max(20, freqHz), now);
    const peakGain = Math.max(0.005, Math.min(0.5, (volume / 255) * 0.3 * scale));
    const durSec = Math.max(0.01, durationMs / 1000);
    gain.gain.setValueAtTime(peakGain, now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + durSec);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + durSec + 0.01);
    return frames;
  }

  public playStartup(): void {
    const scale = this.getChannelScale('synth');
    HR_HOST_SDK.sys.playKernelTone(622, 120, Math.round(160 * scale));
    if (!this.isEnabled() || scale <= 0) return;
    const ctx = this.getContext();
    if (!ctx) return;

    const now = ctx.currentTime;
    const notes = [
      { freq: 155.56, time: 0.0, duration: 2.8, gain: 0.25 },
      { freq: 233.08, time: 0.25, duration: 2.6, gain: 0.22 },
      { freq: 207.65, time: 0.55, duration: 2.4, gain: 0.20 },
      { freq: 311.13, time: 0.85, duration: 2.8, gain: 0.26 },
      { freq: 466.16, time: 1.15, duration: 2.9, gain: 0.24 },
      { freq: 622.25, time: 1.45, duration: 3.2, gain: 0.28 },
      { freq: 932.33, time: 1.75, duration: 2.9, gain: 0.16 },
    ];

    notes.forEach(n => {
      const osc = ctx.createOscillator();
      const osc2 = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc2.type = 'triangle';
      osc.frequency.setValueAtTime(n.freq, now + n.time);
      osc2.frequency.setValueAtTime(n.freq * 1.002, now + n.time);
      gain.gain.setValueAtTime(0.0001, now + n.time);
      gain.gain.exponentialRampToValueAtTime(Math.max(0.001, n.gain * scale), now + n.time + 0.15);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + n.time + n.duration);
      osc.connect(gain);
      osc2.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + n.time);
      osc2.start(now + n.time);
      osc.stop(now + n.time + n.duration + 0.1);
      osc2.stop(now + n.time + n.duration + 0.1);
    });
  }

  public playShutdown(): void {
    const scale = this.getChannelScale('synth');
    HR_HOST_SDK.sys.playKernelTone(311, 120, Math.round(150 * scale));
    if (!this.isEnabled() || scale <= 0) return;
    const ctx = this.getContext();
    if (!ctx) return;

    const now = ctx.currentTime;
    const notes = [
      { freq: 622.25, time: 0.0, duration: 1.2, gain: 0.26 },
      { freq: 466.16, time: 0.22, duration: 1.3, gain: 0.24 },
      { freq: 415.30, time: 0.44, duration: 1.4, gain: 0.22 },
      { freq: 311.13, time: 0.68, duration: 1.8, gain: 0.25 },
      { freq: 233.08, time: 0.95, duration: 2.0, gain: 0.22 },
      { freq: 155.56, time: 1.25, duration: 2.4, gain: 0.26 },
    ];

    notes.forEach(n => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(n.freq, now + n.time);
      gain.gain.setValueAtTime(0.0001, now + n.time);
      gain.gain.exponentialRampToValueAtTime(Math.max(0.001, n.gain * scale), now + n.time + 0.08);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + n.time + n.duration);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + n.time);
      osc.stop(now + n.time + n.duration + 0.05);
    });
  }

  public playError(): void {
    const scale = this.getChannelScale('wave');
    HR_HOST_SDK.sys.playKernelTone(147, 90, Math.round(180 * scale));
    if (!this.isEnabled() || scale <= 0) return;
    const ctx = this.getContext();
    if (!ctx) return;

    const now = ctx.currentTime;
    [146.83, 174.61, 220.0].forEach(freq => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(freq, now);
      gain.gain.setValueAtTime(Math.max(0.001, 0.3 * scale), now);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.65);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.7);
    });
  }

  public playDing(): void {
    const scale = this.getChannelScale('wave');
    HR_HOST_SDK.sys.playKernelTone(1047, 70, Math.round(150 * scale));
    if (!this.isEnabled() || scale <= 0) return;
    const ctx = this.getContext();
    if (!ctx) return;

    const now = ctx.currentTime;
    [1046.5, 1318.51].forEach(freq => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, now);
      gain.gain.setValueAtTime(Math.max(0.001, 0.25 * scale), now);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.55);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.6);
    });
  }

  public playClick(): void {
    const scale = this.getChannelScale('wave');
    HR_HOST_SDK.sys.playKernelTone(800, 25, Math.round(96 * scale));
    if (!this.isEnabled() || scale <= 0) return;
    const ctx = this.getContext();
    if (!ctx) return;

    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(800, now);
    osc.frequency.exponentialRampToValueAtTime(200, now + 0.03);
    gain.gain.setValueAtTime(Math.max(0.001, 0.12 * scale), now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.035);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.04);
  }
}

export const AUDIO_ENGINE = new AudioEngine();
