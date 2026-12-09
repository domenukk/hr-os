/**
 * HR-OS Volume Control Application (volume.elf)
 * =============================================
 * Master audio mixer window with multi-channel balance, volume sliders,
 * mute toggles, and real-time Web Audio API sound synthesis persisted on AUDIO_ENGINE.
 */

import { AppDefinition, AppId, StartMenuSlot, WindowManagerInterface } from '../core/types';
import { SVG_ICONS } from '../ui/icons';
import { AUDIO_ENGINE } from '../core/audio';

export const VolumePopupApp: AppDefinition = {
  id: AppId.Volume,
  name: 'Volume Control',
  subtitle: 'Master Audio Mixer',
  binaryPath: '/bin/volume.elf',
  iconSvg: SVG_ICONS.xpVolume,
  iconBg: 'transparent',
  category: 'System',
  defaultWidth: 316,
  defaultHeight: 270,
  startMenuSlot: StartMenuSlot.TrayApplet,
  desktopShortcut: false,
  cliAliases: ['volume', 'volume.elf', 'mixer'],
  hotkeys: ['PageDown', 'pagedown', 'PgDn', 'v', 'V', 'KeyV'],
  dismissOnEscape: true,
  trayBadgeHtml: `<span style="width:15px;height:15px;display:inline-flex;align-items:center;justify-content:center;">${SVG_ICONS.xpVolume}</span>`,
  launch: (wm: WindowManagerInterface) => {
    wm.openWindow({
      id: AppId.Volume,
      title: 'Volume Control',
      iconSvg: SVG_ICONS.volume,
      iconBg: 'transparent',
      width: 316,
      height: 270,
      maximizable: false,
      x: 470,
      y: 150,
      contentRenderer: (body) => {
        body.style.background = '#ece9d8';
        body.style.backgroundColor = '#ece9d8';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';

        const initState = AUDIO_ENGINE.getMixerState();

        body.innerHTML = `
          <div class="volume-container xp-volume-skin" style="display:flex;flex-direction:column;height:100%;background:#ece9d8;background-color:#ece9d8;border:1px solid #ece9d8;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;color:#111827;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;">

            <!-- Menu Bar -->
            <div class="window-menubar" style="background:#ece9d8;background-color:#ece9d8;position:relative;border-bottom:1px solid #d4d0c8;border-radius: 0;box-shadow: none;height:20px;line-height:16px;padding:2px 8px;box-sizing:border-box;display:flex;gap:12px;font-size:11px;color:#111827;">
              <span class="menubar-item" style="cursor:pointer;padding:1px 4px;color:#111827;"><u>O</u>ptions</span>
              <span class="menubar-item" style="cursor:pointer;padding:1px 4px;color:#111827;"><u>H</u>elp</span>
            </div>

            <!-- Mixer Channels Panel -->
            <div style="flex:1;display:flex;flex-direction:row;gap:6px;padding:6px 8px;box-sizing:border-box;background:#ece9d8;background-color:#ece9d8;">

              <!-- Channel 1: Master -->
              <div style="flex:1;display:flex;flex-direction:column;align-items:center;border:1px groove #ffffff;border-radius: 0;padding:4px 4px;background:#ece9d8;box-sizing:border-box;">
                <div style="font-size:10px;font-weight:bold;text-align:center;margin-bottom:4px;color:#111827;">Master</div>
                <div style="font-size:9px;color:#475569;margin-bottom:1px;">Balance:</div>
                <div style="display:flex;align-items:center;gap:2px;width:90%;justify-content:space-between;font-size:8px;color:#64748b;">
                  <span>L</span>
                  <input id="vol-master-bal" type="range" min="-50" max="50" value="${initState.masterBalance}" style="width:52px;height:12px;cursor:pointer;" />
                  <span>R</span>
                </div>
                <div style="font-size:9px;color:#334155;margin-top:6px;margin-bottom:2px;">Volume: <b id="vol-master-pct" style="display:inline-block;min-width:32px;text-align:right;font-variant-numeric:tabular-nums;">${initState.masterVolume}%</b></div>
                <div style="flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;width:100%;">
                  <div style="width:18px;height:52px;background:#0f172a;border:1px solid #7f9db9;display:flex;flex-direction:column;justify-content:flex-end;padding:2px;box-sizing:border-box;">
                    <div id="vol-master-bar" style="width:100%;height:${initState.masterMuted ? 0 : initState.masterVolume}%;background:${initState.masterMuted ? '#475569' : '#22c55e'};"></div>
                  </div>
                  <input id="vol-master-slider" type="range" min="0" max="100" value="${initState.masterVolume}"
                    style="width: 72px; height: 14px; cursor: pointer;" />
                </div>
                <div style="display:flex;align-items:center;gap:3px;margin-top:4px;">
                  <input id="vol-master-mute" type="checkbox" ${initState.masterMuted ? 'checked' : ''} style="cursor:pointer;" />
                  <label for="vol-master-mute" style="font-size:9.5px;cursor:pointer;color:#111827;"><u>M</u>ute all</label>
                </div>
              </div>

              <!-- Channel 2: Wave -->
              <div style="flex:1;display:flex;flex-direction:column;align-items:center;border:1px groove #ffffff;border-radius: 0;padding:4px 4px;background:#ece9d8;box-sizing:border-box;">
                <div style="font-size:10px;font-weight:bold;text-align:center;margin-bottom:4px;color:#111827;">Wave</div>
                <div style="font-size:9px;color:#475569;margin-bottom:1px;">Balance:</div>
                <div style="display:flex;align-items:center;gap:2px;width:90%;justify-content:space-between;font-size:8px;color:#64748b;">
                  <span>L</span>
                  <input id="vol-wave-bal" type="range" min="-50" max="50" value="${initState.waveBalance}" style="width:52px;height:12px;cursor:pointer;" />
                  <span>R</span>
                </div>
                <div style="font-size:9px;color:#334155;margin-top:6px;margin-bottom:2px;">Volume: <b id="vol-wave-pct" style="display:inline-block;min-width:32px;text-align:right;font-variant-numeric:tabular-nums;">${initState.waveVolume}%</b></div>
                <div style="flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;width:100%;">
                  <div style="width:18px;height:52px;background:#0f172a;border:1px solid #7f9db9;display:flex;flex-direction:column;justify-content:flex-end;padding:2px;box-sizing:border-box;">
                    <div id="vol-wave-bar" style="width:100%;height:${initState.masterMuted || initState.waveMuted ? 0 : initState.waveVolume}%;background:${initState.masterMuted || initState.waveMuted ? '#475569' : '#22c55e'};"></div>
                  </div>
                  <input id="vol-wave-slider" type="range" min="0" max="100" value="${initState.waveVolume}"
                    style="width: 72px; height: 14px; cursor: pointer;" />
                </div>
                <div style="display:flex;align-items:center;gap:3px;margin-top:4px;">
                  <input id="vol-wave-mute" type="checkbox" ${initState.waveMuted ? 'checked' : ''} style="cursor:pointer;" />
                  <label for="vol-wave-mute" style="font-size:9.5px;cursor:pointer;color:#111827;">Mute</label>
                </div>
              </div>

              <!-- Channel 3: SW Synth -->
              <div style="flex:1;display:flex;flex-direction:column;align-items:center;border:1px groove #ffffff;border-radius: 0;padding:4px 4px;background:#ece9d8;box-sizing:border-box;">
                <div style="font-size:10px;font-weight:bold;text-align:center;margin-bottom:4px;color:#111827;">SW Synth</div>
                <div style="font-size:9px;color:#475569;margin-bottom:1px;">Balance:</div>
                <div style="display:flex;align-items:center;gap:2px;width:90%;justify-content:space-between;font-size:8px;color:#64748b;">
                  <span>L</span>
                  <input id="vol-synth-bal" type="range" min="-50" max="50" value="${initState.synthBalance}" style="width:52px;height:12px;cursor:pointer;" />
                  <span>R</span>
                </div>
                <div style="font-size:9px;color:#334155;margin-top:6px;margin-bottom:2px;">Volume: <b id="vol-synth-pct" style="display:inline-block;min-width:32px;text-align:right;font-variant-numeric:tabular-nums;">${initState.synthVolume}%</b></div>
                <div style="flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;width:100%;">
                  <div style="width:18px;height:52px;background:#0f172a;border:1px solid #7f9db9;display:flex;flex-direction:column;justify-content:flex-end;padding:2px;box-sizing:border-box;">
                    <div id="vol-synth-bar" style="width:100%;height:${initState.masterMuted || initState.synthMuted ? 0 : initState.synthVolume}%;background:${initState.masterMuted || initState.synthMuted ? '#475569' : '#22c55e'};"></div>
                  </div>
                  <input id="vol-synth-slider" type="range" min="0" max="100" value="${initState.synthVolume}"
                    style="width: 72px; height: 14px; cursor: pointer;" />
                </div>
                <div style="display:flex;align-items:center;gap:3px;margin-top:4px;">
                  <input id="vol-synth-mute" type="checkbox" ${initState.synthMuted ? 'checked' : ''} style="cursor:pointer;" />
                  <label for="vol-synth-mute" style="font-size:9.5px;cursor:pointer;color:#111827;">Mute</label>
                </div>
              </div>

            </div>

            <!-- Footer Audio Test Bar -->
            <div style="background:#ece9d8;background-color:#ece9d8;border-top:1px solid #d4d0c8;padding:4px 8px;display:flex;align-items:center;justify-content:space-between;box-sizing:border-box;height:30px;">
              <span id="vol-status-label" style="font-size:10px;color:#475569;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;flex:1;min-width:0;margin-right:6px;">PCM Stereo Audio</span>
              <div style="display:flex;gap:4px;flex-shrink:0;">
                <button id="vol-test-ding" style="background:#ece9d8;color:#111827;border:1px solid #7f9db9;border-radius: 0;padding:2px 8px;font-size:10.5px;cursor:pointer;box-shadow: none;">Test Ding</button>
                <button id="vol-test-chime" style="background:#ece9d8;color:#111827;border:1px solid #7f9db9;border-radius: 0;padding:2px 8px;font-size:10.5px;cursor:pointer;box-shadow: none;">Chime</button>
              </div>
            </div>

          </div>
        `;

        const masterSlider = body.querySelector('#vol-master-slider') as HTMLInputElement | null;
        const waveSlider = body.querySelector('#vol-wave-slider') as HTMLInputElement | null;
        const synthSlider = body.querySelector('#vol-synth-slider') as HTMLInputElement | null;
        const masterBal = body.querySelector('#vol-master-bal') as HTMLInputElement | null;
        const waveBal = body.querySelector('#vol-wave-bal') as HTMLInputElement | null;
        const synthBal = body.querySelector('#vol-synth-bal') as HTMLInputElement | null;
        const masterPct = body.querySelector('#vol-master-pct') as HTMLElement | null;
        const wavePct = body.querySelector('#vol-wave-pct') as HTMLElement | null;
        const synthPct = body.querySelector('#vol-synth-pct') as HTMLElement | null;
        const masterBar = body.querySelector('#vol-master-bar') as HTMLElement | null;
        const waveBar = body.querySelector('#vol-wave-bar') as HTMLElement | null;
        const synthBar = body.querySelector('#vol-synth-bar') as HTMLElement | null;
        const masterMute = body.querySelector('#vol-master-mute') as HTMLInputElement | null;
        const waveMute = body.querySelector('#vol-wave-mute') as HTMLInputElement | null;
        const synthMute = body.querySelector('#vol-synth-mute') as HTMLInputElement | null;
        const statusLabel = body.querySelector('#vol-status-label') as HTMLElement | null;
        const testDingBtn = body.querySelector('#vol-test-ding') as HTMLButtonElement | null;
        const testChimeBtn = body.querySelector('#vol-test-chime') as HTMLButtonElement | null;

        const persistAndSyncVisuals = () => {
          const updated = AUDIO_ENGINE.setMixerState({
            masterVolume: parseInt(masterSlider?.value || '85', 10),
            waveVolume: parseInt(waveSlider?.value || '90', 10),
            synthVolume: parseInt(synthSlider?.value || '75', 10),
            masterBalance: parseInt(masterBal?.value || '0', 10),
            waveBalance: parseInt(waveBal?.value || '0', 10),
            synthBalance: parseInt(synthBal?.value || '0', 10),
            masterMuted: Boolean(masterMute?.checked),
            waveMuted: Boolean(waveMute?.checked),
            synthMuted: Boolean(synthMute?.checked),
          });
          const allMuted = updated.masterMuted;
          const wMuted = allMuted || updated.waveMuted;
          const sMuted = allMuted || updated.synthMuted;

          if (masterPct) masterPct.textContent = `${updated.masterVolume}%`;
          if (wavePct) wavePct.textContent = `${updated.waveVolume}%`;
          if (synthPct) synthPct.textContent = `${updated.synthVolume}%`;

          if (masterBar) {
            masterBar.style.height = `${allMuted ? 0 : updated.masterVolume}%`;
            masterBar.style.background = allMuted ? '#475569' : '#22c55e';
          }
          if (waveBar) {
            waveBar.style.height = `${wMuted ? 0 : updated.waveVolume}%`;
            waveBar.style.background = wMuted ? '#475569' : '#22c55e';
          }
          if (synthBar) {
            synthBar.style.height = `${sMuted ? 0 : updated.synthVolume}%`;
            synthBar.style.background = sMuted ? '#475569' : '#22c55e';
          }

          if (statusLabel) {
            if (allMuted) {
              statusLabel.textContent = 'Master Output Muted';
            } else {
              const wLabel = updated.waveMuted ? 'Muted' : `${updated.waveVolume}%`;
              const sLabel = updated.synthMuted ? 'Muted' : `${updated.synthVolume}%`;
              statusLabel.textContent = `Master ${updated.masterVolume}% / Wave ${wLabel} / Synth ${sLabel}`;
            }
          }
        };

        persistAndSyncVisuals();

        if (masterSlider) {
          masterSlider.oninput = () => persistAndSyncVisuals();
          masterSlider.onchange = () => { persistAndSyncVisuals(); AUDIO_ENGINE.playDing(); };
        }
        if (waveSlider) {
          waveSlider.oninput = () => persistAndSyncVisuals();
          waveSlider.onchange = () => { persistAndSyncVisuals(); AUDIO_ENGINE.playDing(); };
        }
        if (synthSlider) {
          synthSlider.oninput = () => persistAndSyncVisuals();
          synthSlider.onchange = () => { persistAndSyncVisuals(); AUDIO_ENGINE.playDing(); };
        }
        if (masterBal) masterBal.oninput = () => persistAndSyncVisuals();
        if (waveBal) waveBal.oninput = () => persistAndSyncVisuals();
        if (synthBal) synthBal.oninput = () => persistAndSyncVisuals();

        if (masterMute) {
          masterMute.onchange = () => {
            persistAndSyncVisuals();
            if (!masterMute.checked) {
              AUDIO_ENGINE.playDing();
            }
          };
        }
        if (waveMute) waveMute.onchange = () => persistAndSyncVisuals();
        if (synthMute) synthMute.onchange = () => persistAndSyncVisuals();

        body.querySelectorAll('.window-menubar .menubar-item').forEach(item => {
          (item as HTMLElement).onclick = () => {
            const label = (item.textContent || '').trim().toLowerCase();
            if (label === 'options') {
              if (masterSlider) masterSlider.value = '85';
              if (waveSlider) waveSlider.value = '90';
              if (synthSlider) synthSlider.value = '75';
              if (masterBal) masterBal.value = '0';
              if (waveBal) waveBal.value = '0';
              if (synthBal) synthBal.value = '0';
              if (masterMute) masterMute.checked = false;
              if (waveMute) waveMute.checked = false;
              if (synthMute) synthMute.checked = false;
              persistAndSyncVisuals();
            } else if (label === 'help') {
              AUDIO_ENGINE.playStartup();
              if (statusLabel) statusLabel.textContent = 'PCM Stereo Audio Ready';
            }
          };
        });

        if (testDingBtn) {
          testDingBtn.onclick = () => {
            AUDIO_ENGINE.playDing();
            if (statusLabel) statusLabel.textContent = 'Played Chime Ding (PCM Stereo)';
          };
        }

        if (testChimeBtn) {
          testChimeBtn.onclick = () => {
            AUDIO_ENGINE.playStartup();
            if (statusLabel) statusLabel.textContent = 'Played Startup Chime';
          };
        }
      }
    });
  }
};
