// Client-side interactivity for the HR-OS landing page:
// inline live Cobalt desktop controls, QEMU screenshot tabs, and copyable boot snippets.

import { BOOT_SNIPPETS, OS_SLIDES } from "./catalog.js";

interface TabDescriptor {
  readonly id: string;
  readonly label: string;
}

const LIVE_DESKTOP_URL = "desktop_shell.html";
const COPY_FEEDBACK_MS = 1400;

function mountTabs<T extends TabDescriptor>(
  barId: string,
  panelId: string,
  items: readonly T[],
  onSelect: (item: T) => void,
): void {
  const bar = document.getElementById(barId);
  const panel = document.getElementById(panelId);
  if (!bar || !panel || items.length === 0) {
    return;
  }

  const buttons: HTMLButtonElement[] = [];

  const activate = (index: number, focusTab: boolean): void => {
    const clamped = ((index % items.length) + items.length) % items.length;
    const item = items[clamped];
    if (!item) {
      return;
    }
    buttons.forEach((btn, i) => {
      const selected = i === clamped;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.tabIndex = selected ? 0 : -1;
    });
    const activeBtn = buttons[clamped];
    if (activeBtn) {
      panel.setAttribute("aria-labelledby", activeBtn.id);
      if (focusTab) {
        activeBtn.focus();
      }
    }
    onSelect(item);
  };

  items.forEach((item, index) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.role = "tab";
    btn.className = "tab-btn";
    btn.id = `${barId}-${item.id}`;
    btn.textContent = item.label;
    btn.setAttribute("aria-controls", panelId);
    btn.setAttribute("aria-selected", index === 0 ? "true" : "false");
    btn.tabIndex = index === 0 ? 0 : -1;
    btn.addEventListener("click", () => activate(index, false));
    btn.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (ev.key === "ArrowRight") {
        ev.preventDefault();
        activate(index + 1, true);
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        activate(index - 1, true);
      } else if (ev.key === "Home") {
        ev.preventDefault();
        activate(0, true);
      } else if (ev.key === "End") {
        ev.preventDefault();
        activate(items.length - 1, true);
      }
    });
    bar.appendChild(btn);
    buttons.push(btn);
  });

  activate(0, false);
}

function wireCopyButton(button: HTMLButtonElement, getText: () => string): void {
  let timer: number | null = null;
  button.addEventListener("click", () => {
    const text = getText();
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      return;
    }
    navigator.clipboard.writeText(text).then(
      () => {
        button.textContent = "Copied";
        if (timer !== null) {
          window.clearTimeout(timer);
        }
        timer = window.setTimeout(() => {
          button.textContent = "Copy";
          timer = null;
        }, COPY_FEEDBACK_MS);
      },
      (err: unknown) => {
        console.warn("Clipboard write rejected:", err);
      },
    );
  });
}

function initLiveDesktop(): void {
  const toggleBtn = document.getElementById("os-live-toggle-btn") as HTMLButtonElement | null;
  const rebootBtn = document.getElementById("os-live-reboot-btn") as HTMLButtonElement | null;
  const wrap = document.getElementById("os-live-frame-wrap");
  const frame = document.getElementById("os-live-iframe") as HTMLIFrameElement | null;
  if (!toggleBtn || !wrap || !frame) {
    return;
  }

  let booted = frame.getAttribute("src") === LIVE_DESKTOP_URL && !wrap.hidden;

  const syncLabels = (): void => {
    toggleBtn.textContent = booted ? "Hide Live Desktop" : "Boot Live Desktop";
    if (rebootBtn) {
      rebootBtn.hidden = !booted;
    }
  };
  syncLabels();

  toggleBtn.addEventListener("click", () => {
    if (!booted) {
      frame.addEventListener("load", () => { frame.focus(); frame.contentWindow?.focus(); }, { once: true });
      frame.src = LIVE_DESKTOP_URL;
      wrap.hidden = false;
      booted = true;
    } else {
      wrap.hidden = true;
      frame.removeAttribute("src");
      booted = false;
    }
    syncLabels();
  });

  if (rebootBtn) {
    rebootBtn.addEventListener("click", () => {
      if (!booted) {
        return;
      }
      frame.addEventListener("load", () => { frame.focus(); frame.contentWindow?.focus(); }, { once: true });
      frame.src = `${LIVE_DESKTOP_URL}?reboot=${Date.now()}`;
    });
  }

  const launchAppInDesktop = (appId: string): void => {
    const slug = appId.replace(/^app-/, "");
    if (!booted) {
      frame.addEventListener("load", () => { frame.focus(); frame.contentWindow?.focus(); }, { once: true });
      frame.src = `${LIVE_DESKTOP_URL}?app=${encodeURIComponent(slug)}`;
      wrap.hidden = false;
      booted = true;
      syncLabels();
      return;
    }
    const win = frame.contentWindow;
    if (win) {
      try {
        win.dispatchEvent(new CustomEvent("hr:launch-app", { detail: { appId } }));
        frame.focus();
        win.focus();
        return;
      } catch (err: unknown) {
        console.warn("Direct iframe launch fell back to URL reload:", err);
      }
    }
    frame.addEventListener("load", () => { frame.focus(); frame.contentWindow?.focus(); }, { once: true });
    frame.src = `${LIVE_DESKTOP_URL}?app=${encodeURIComponent(slug)}`;
  };

  document.querySelectorAll<HTMLButtonElement>("[data-launch-app]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const appId = btn.dataset.launchApp;
      if (appId) {
        launchAppInDesktop(appId);
      }
    });
  });
}

function init(): void {
  initLiveDesktop();

  const osImg = document.getElementById("os-slide-img") as HTMLImageElement | null;
  const osCap = document.getElementById("os-slide-caption");
  mountTabs("os-tabs", "os-panel", OS_SLIDES, (slide) => {
    if (osImg) {
      osImg.src = slide.src;
      osImg.alt = slide.alt;
    }
    if (osCap) {
      osCap.textContent = slide.caption;
    }
  });

  const bootCode = document.getElementById("boot-code");
  let currentBootCode = "";
  mountTabs("boot-tabs", "boot-panel", BOOT_SNIPPETS, (snippet) => {
    currentBootCode = snippet.code;
    if (bootCode) {
      bootCode.textContent = snippet.code;
    }
  });

  const heroCopyBtn = document.getElementById("hero-copy-btn") as HTMLButtonElement | null;
  if (heroCopyBtn) {
    wireCopyButton(
      heroCopyBtn,
      () =>
        "git clone https://github.com/domenukk/cit.git && git clone https://github.com/domenukk/hr-lang.git && git clone https://github.com/domenukk/hr-os.git",
    );
  }

  const bootCopyBtn = document.getElementById("boot-copy-btn") as HTMLButtonElement | null;
  if (bootCopyBtn) {
    wireCopyButton(bootCopyBtn, () => currentBootCode);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
