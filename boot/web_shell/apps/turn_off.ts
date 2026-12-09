/**
 * HR-OS Cobalt Turn Off Computer Modal
 * ==================================
 * Authentic 3-button modal: Standby, Turn Off, and Restart.
 */

import { AppDefinition, AppId, StartMenuSlot, WindowManagerInterface } from '../core/types';
import { SVG_ICONS } from '../ui/icons';
import { AUDIO_ENGINE } from '../core/audio';

export const TurnOffApp: AppDefinition = {
  id: AppId.TurnOff,
  name: 'Turn Off Computer',
  subtitle: 'Power Management',
  binaryPath: '/bin/shutdown.elf',
  iconSvg: SVG_ICONS.xpPowerTurnoff,
  iconBg: 'transparent',
  category: 'System',
  startMenuSlot: StartMenuSlot.FooterPower,
  startMenuLabel: 'Turn Off Computer',
  desktopShortcut: false,
  cliAliases: ['shutdown', 'shutdown.elf', 'turnoff'],
  hotkeys: ['End', 'end', 'x', 'X', 'KeyX'],
  dismissOnEscape: true,
  launch: (wm: WindowManagerInterface) => {
    AUDIO_ENGINE.playClick();

    let overlay = document.getElementById('xp-turnoff-overlay');
    if (!overlay) {
      overlay = document.createElement('div');
      overlay.id = 'xp-turnoff-overlay';
      overlay.style.cssText = `
        position: fixed;
        inset: 0;
        background: rgba(15, 23, 42, 0.65);
        backdrop-filter: grayscale(60%) blur(1px);
        z-index: 999999;
        display: flex;
        align-items: center;
        justify-content: center;
        user-select: none;
        font-family: DejaVu Sans, sans-serif;
      `;

      overlay.innerHTML = `
        <div id="xp-turnoff-box" class="turnoff-modal" style="
          width: 320px;
          background: #003399; background-color: #003399;
          
          position: relative;
          border: 2px solid #0055ea;
          border-radius: 0;
          box-shadow: none;
          overflow: hidden;
          display: flex;
          flex-direction: column;
          box-sizing: border-box;
        ">
          <!-- Header -->
          <div style="
            height: 38px;
            background: #1d5ebf; background-color: #1d5ebf;
            border: 1px solid #1d5ebf;
            border-bottom: 2px solid #c19c79;
            box-sizing: border-box;
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 12px;
          ">
            <div style="color: #ffffff; font-weight: bold; font-size: 13px; ">
              Turn off computer
            </div>
            <div style="width: 20px; height: 20px; display: flex; align-items: center;">
              ${SVG_ICONS.hrosCrest}
            </div>
          </div>

          <!-- Buttons Row -->
          <div style="
            padding: 24px 16px;
            background: #003399; background-color: #003399;
            border: 1px solid #003399;
            box-sizing: border-box;
            display: flex;
            justify-content: space-around;
            align-items: center;
          ">
            <!-- Standby -->
            <div id="btn-power-standby" class="power-option" style="
              display: flex;
              flex-direction: column;
              align-items: center;
              gap: 8px;
              cursor: pointer;
              width: 70px;
            ">
              <div class="power-circle" style="
                width: 38px;
                height: 38px;
                border-radius: 0;
                background: #eab308;
                border: 1px solid #ffffff;
                box-shadow: none;
                display: flex;
                align-items: center;
                justify-content: center;
              ">
                <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" fill="#ffffff"/></svg>
              </div>
              <div style="color: #ffffff; font-size: 11px; ">Stand By</div>
            </div>

            <!-- Turn Off -->
            <div id="btn-power-turnoff" class="power-option" style="
              display: flex;
              flex-direction: column;
              align-items: center;
              gap: 8px;
              cursor: pointer;
              width: 70px;
            ">
              <div class="power-circle" style="
                width: 38px;
                height: 38px;
                border-radius: 0;
                background: #e11d48;
                border: 1px solid #ffffff;
                box-shadow: none;
                display: flex;
                align-items: center;
                justify-content: center;
              ">
                <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/></svg>
              </div>
              <div style="color: #ffffff; font-size: 11px; "><u>T</u>urn Off</div>
            </div>

            <!-- Restart -->
            <div id="btn-power-restart" class="power-option" style="
              display: flex;
              flex-direction: column;
              align-items: center;
              gap: 8px;
              cursor: pointer;
              width: 70px;
            ">
              <div class="power-circle" style="
                width: 38px;
                height: 38px;
                border-radius: 0;
                background: #16a34a;
                border: 1px solid #ffffff;
                box-shadow: none;
                display: flex;
                align-items: center;
                justify-content: center;
              ">
                <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M23 4v6h-6"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
              </div>
              <div style="color: #ffffff; font-size: 11px; "><u>R</u>estart</div>
            </div>
          </div>

          <!-- Footer with Cancel Button -->
          <div style="
            padding: 8px 14px;
            background: #002673; background-color: #002673;
            border: 1px solid #002673;
            box-sizing: border-box;
            display: flex;
            justify-content: flex-end;
          ">
            <button id="btn-power-cancel" style="
              min-width: 72px;
              height: 22px;
              font-family: DejaVu Sans, sans-serif;
              font-size: 11px;
              border: 1px solid #7f9db9;
              background: #ece9d8;
              box-shadow: none;
              border-radius: 0;
              cursor: pointer;
              outline: none;
              color: #000;
            ">
              Cancel
            </button>
          </div>
        </div>
      `;

      document.body.appendChild(overlay);
    }

    overlay.style.display = 'flex';

    const currentOverlay = overlay;
    const closeModal = () => {
      currentOverlay.style.display = 'none';
    };

    const cancelBtn = currentOverlay.querySelector('#btn-power-cancel') as HTMLElement;
    if (cancelBtn) cancelBtn.onclick = closeModal;

    currentOverlay.onclick = (e) => {
      if (e.target === currentOverlay) closeModal();
    };

    // 1. Standby handler
    const standbyBtn = overlay.querySelector('#btn-power-standby') as HTMLElement;
    if (standbyBtn) {
      standbyBtn.onclick = (clickEvt: MouseEvent) => {
        clickEvt.stopPropagation();
        closeModal();
        document.getElementById('xp-standby-screen')?.remove();
        // Enter screen standby (black screen)
        const standbyScreen = document.createElement('div');
        standbyScreen.id = 'xp-standby-screen';
        standbyScreen.style.cssText = `
          position: fixed;
          inset: 0;
          background: #000000;
          z-index: 9999999;
          display: flex;
          align-items: center;
          justify-content: center;
          color: #334155;
          font-family: DejaVu Sans, sans-serif;
          font-size: 12px;
          cursor: pointer;
        `;
        standbyScreen.innerHTML = `<div>[ Standby Mode &#8212; Press any key or click to wake ]</div>`;
        let awakened = false;
        const wakeEvents: readonly string[] = ['keydown', 'mousedown', 'click'];
        const wakeUp = (wakeEvt: Event) => {
          if (awakened) return;
          awakened = true;
          if (typeof wakeEvt.preventDefault === 'function') wakeEvt.preventDefault();
          if (typeof wakeEvt.stopPropagation === 'function') wakeEvt.stopPropagation();
          if (typeof wakeEvt.stopImmediatePropagation === 'function') wakeEvt.stopImmediatePropagation();
          for (const evtName of wakeEvents) {
            window.removeEventListener(evtName, wakeUp, true);
          }
          AUDIO_ENGINE.playDing();
          standbyScreen.remove();
        };
        for (const evtName of wakeEvents) {
          window.addEventListener(evtName, wakeUp, true);
        }
        document.body.appendChild(standbyScreen);
      };
    }

    // 2. Turn Off handler
    const turnoffBtn = overlay.querySelector('#btn-power-turnoff') as HTMLElement;
    if (turnoffBtn) {
      turnoffBtn.onclick = () => {
        closeModal();
        AUDIO_ENGINE.playShutdown();

        // Shutdown splash screen
        const shutdownScreen = document.createElement('div');
        shutdownScreen.id = 'xp-shutdown-screen';
        shutdownScreen.style.cssText = `
          position: fixed;
          inset: 0;
          background: #003399;
          z-index: 9999999;
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          gap: 16px;
          color: #ffffff;
          font-family: DejaVu Sans, sans-serif;
        `;
        shutdownScreen.innerHTML = `
          <div style="width: 48px; height: 48px; display: flex; align-items: center; justify-content: center;">
            ${SVG_ICONS.hrosCrest}
          </div>
          <div id="shutdown-message" style="font-size: 16px; font-weight: bold; ">
            HR-OS is shutting down...
          </div>
        `;
        document.body.appendChild(shutdownScreen);

        setTimeout(() => {
          const msg = shutdownScreen.querySelector('#shutdown-message') as HTMLElement;
          if (msg) {
            msg.innerHTML = `
              <div style="color:#f97316;font-size:18px;margin-bottom:12px;">It is now safe to turn off your computer.</div>
              <button id="xp-power-on-btn" style="padding:6px 14px;border:1px solid #7f9db9;border-radius: 0;background:#ece9d8;color:#003399;font-weight:bold;cursor:pointer;font-family:DejaVu Sans,sans-serif;">Power On</button>
            `;
            const pwrOnBtn = shutdownScreen.querySelector('#xp-power-on-btn') as HTMLElement;
            if (pwrOnBtn) {
              pwrOnBtn.onclick = () => {
                shutdownScreen.remove();
                AUDIO_ENGINE.playStartup();
              };
            }
          }
        }, 2200);
      };
    }

    // 3. Restart handler
    const restartBtn = overlay.querySelector('#btn-power-restart') as HTMLElement;
    if (restartBtn) {
      restartBtn.onclick = () => {
        closeModal();
        AUDIO_ENGINE.playShutdown();

        const restartScreen = document.createElement('div');
        restartScreen.style.cssText = `
          position: fixed;
          inset: 0;
          background: #003399;
          z-index: 9999999;
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          gap: 16px;
          color: #ffffff;
          font-family: DejaVu Sans, sans-serif;
        `;
        restartScreen.innerHTML = `
          <div style="width: 48px; height: 48px; display: flex; align-items: center; justify-content: center;">
            ${SVG_ICONS.hrosCrest}
          </div>
          <div style="font-size: 16px; font-weight: bold; ">
            HR-OS is restarting...
          </div>
        `;
        document.body.appendChild(restartScreen);

        setTimeout(() => {
          restartScreen.remove();
          AUDIO_ENGINE.playStartup();
          wm.notify('System restarted successfully.', 'success', 'HR-OS');
        }, 2000);
      };
    }
  }
};
