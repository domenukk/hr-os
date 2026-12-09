/**
 * HR-OS Help and Support Center Application
 * =========================================
 * Cobalt Classic Help and Support Center with interactive topics,
 * search indexing, article reader view, and diagnostics knowledgebase.
 */

import { AppDefinition, AppId, StartMenuSlot, WindowManagerInterface } from "../core/types";
import { applySolidSurface } from "../core/surface";
import { SVG_ICONS } from "../ui/icons";
import { AUDIO_ENGINE } from "../core/audio";

const HELP_APP_ID = AppId.Help;
const HELP_APP_TITLE = "Help and Support Center";

function escapeHelpHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const CHEVRON_RIGHT_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:middle;flex-shrink:0;"><polyline points="6 3.5 10.5 8 6 12.5"/></svg>`;
const CHEVRON_LEFT_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block;"><polyline points="10 3.5 5.5 8 10 12.5"/></svg>`;

interface HelpArticle {
  id: string;
  title: string;
  category: string;
  bodyHtml: string;
}

const ARTICLES: Record<string, HelpArticle> = {
  whats_new: {
    id: "whats_new",
    title: "What is New in HR-OS Desktop",
    category: "System Overview",
    bodyHtml: `
      <h3 style="color:#003399;margin-top:0;">Welcome to HR-OS Desktop</h3>
      <p>HR-OS executes an HTML5/CSS3/TypeScript desktop environment bare-metal on x86_64 hardware utilizing the Servo WebEngine.</p>
      <ul style="line-height:1.6;">
        <li><strong>Servo WebEngine:</strong> Powered by Stylo parallel CSS cascade engine, WebRender SWGL hardware-assisted rasterizer, and SpiderMonkey JIT JavaScript runtime.</li>
        <li><strong>ExFAT &amp; VFS:</strong> Bare-metal 64-bit ExFAT transaction filesystem with in-memory buffer cache (read-hits, dirty sector tracking, and write-back flushing).</li>
        <li><strong>WASI Preview 1 Runtime:</strong> Direct in-browser WebAssembly execution supporting <code>fd_write</code>, <code>fd_read</code>, <code>clock_time_get</code>, and system calls.</li>
        <li><strong>Gigabit Networking:</strong> VirtIO-Net and Intel PRO/1000 (E1000) Ethernet driver support with DHCP and TCP/IP stack.</li>
      </ul>
    `,
  },
  networking: {
    id: "networking",
    title: "Networking and the Web",
    category: "Connectivity",
    bodyHtml: `
      <h3 style="color:#003399;margin-top:0;">Network Configuration &amp; Telemetry</h3>
      <p>HR-OS automatically configures virtual Ethernet interface <code>eth0</code> during boot via the microkernel network driver.</p>
      <ul style="line-height:1.6;">
        <li><strong>IP Address:</strong> 10.0.2.15 (Assigned via QEMU user-mode DHCP)</li>
        <li><strong>Default Gateway:</strong> 10.0.2.2</li>
        <li><strong>DNS Server:</strong> 10.0.2.3</li>
        <li><strong>Web Browser:</strong> Supports HTTP, HTTPS (TLS 1.3), and ExFAT local document navigation with HTML5/CSS sanitization and W3C Acid2 compliance.</li>
      </ul>
    `,
  },
  hardware: {
    id: "hardware",
    title: "Hardware Specifications & Architecture",
    category: "Hardware",
    bodyHtml: `
      <h3 style="color:#003399;margin-top:0;">x86_64 SMP Microkernel Architecture</h3>
      <p>HR-OS runs in 64-bit Long Mode at Ring 0 with hardware paging enabled.</p>
      <ul style="line-height:1.6;">
        <li><strong>CPU:</strong> x86_64 SMP (Haswell instruction set, AVX2 SIMD vector extensions).</li>
        <li><strong>Linear Framebuffer:</strong> Dynamic BGA/VBE linear VRAM (<code>800x600</code> to <code>1920x1080</code>) at physical address <code>0xFD000000</code> with 32-bit BGRX8888 surfaces.</li>
        <li><strong>Input:</strong> PS/2 dual-channel keyboard and mouse controller with hardware cursor overlay.</li>
        <li><strong>Audio:</strong> Web Audio API PCM stereo synthesizer and kernel tone bridge.</li>
      </ul>
    `,
  },
  terminal: {
    id: "terminal",
    title: "Command-Line Utilities & Keyboard Shortcuts",
    category: "Tools",
    bodyHtml: `
      <h3 style="color:#003399;margin-top:0;">HR-OS Shell Commands &amp; Shortcuts</h3>
      <p>The Command Prompt (<code>/bin/sh</code>) supports quoted arguments, streaming pipes (<code>|</code>), output redirection (<code>&gt;</code>, <code>&gt;&gt;</code>), and built-in utilities:</p>
      <ul style="line-height:1.6;">
        <li><code>hr check &lt;file.hr&gt;</code>, <code>hr fmt &lt;file.hr&gt;</code>, <code>hr build &lt;file.hr&gt;</code>, <code>hr run &lt;app&gt;</code>: Verify, format, build, and launch HR-Lang programs via <code>hr_frontend.wasm</code>.</li>
        <li><code>ls [-la1]</code>, <code>cd</code>, <code>pwd</code>, <code>cat</code>, <code>touch</code>, <code>mkdir</code>, <code>rm</code>, <code>tree</code>, <code>grep</code>, <code>wc</code>, <code>head</code>, <code>tail</code>: ExFAT/VFS file and stream tools.</li>
        <li><code>ps</code>, <code>top</code>, <code>kill &lt;pid&gt;</code>, <code>free</code>, <code>uptime</code>, <code>neofetch</code>, <code>exfat</code>, <code>usb</code>, <code>theme</code>: System monitoring and configuration.</li>
        <li><code>ifconfig</code>, <code>netstat</code>, <code>ping</code>, <code>curl &lt;url&gt;</code>, <code>wasi run &lt;file.wasm&gt;</code>: Networking and WASI Preview 1 execution.</li>
        <li><strong>Desktop Shortcuts:</strong> <code>Alt+Tab</code> / <code>Alt+Shift+Tab</code> cycle windows (<code>Esc</code> cancels), <code>Alt+Arrow</code> snaps/maximizes, <code>Alt+Space</code> opens window menu, <code>Win+D</code> shows desktop, <code>Win+R</code> opens Run, <code>Ctrl+W</code> closes browser tab or active window, <code>Ctrl+C/X/V</code> uses system clipboard.</li>
      </ul>
    `,
  },
};

export const HelpApp: AppDefinition = {
  id: HELP_APP_ID,
  name: "Help and Support Center",
  subtitle: "Documentation & Assistance",
  category: "Accessories",
  binaryPath: "/bin/help.elf",
  iconSvg: SVG_ICONS.xpHelp || SVG_ICONS.xpTabHelp,
  iconBg: "#0284c7",
  iconGlow: "#888888",
  defaultWidth: 460,
  defaultHeight: 420,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: "Cosmic Tour & Guide",
  desktopShortcut: false,
  cliAliases: ["help.elf", "tour", "helpctr"],
  hotkeys: ["Delete", "delete", "h", "H", "KeyH", "g", "G", "KeyG"],
  trayBadgeHtml: `<span style="width:15px;height:15px;display:inline-flex;align-items:center;justify-content:center;">${SVG_ICONS.xpTourTray}</span>`,
  launch: (wm: WindowManagerInterface) => {
    const existing = wm.getWindow(HELP_APP_ID);
    if (existing && existing.contentRendered) {
      wm.focusWindow(HELP_APP_ID);
      return;
    }

    AUDIO_ENGINE.playClick();

    let currentArticleId: string | null = null;
    let searchQuery = "";

    wm.openWindow({
      id: HELP_APP_ID,
      title: HELP_APP_TITLE,
      iconSvg: SVG_ICONS.xpTabHelp,
      iconBg: "#0284c7",
      width: 460,
      height: 420,
      x: 70,
      y: 50,
      contentRenderer: (body: HTMLElement) => {
        body.style.background = '#6275d5';
        body.style.backgroundColor = '#6275d5';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';
        
        const renderView = () => {
          body.innerHTML = `
            <div class="help-container xp-help-container" style="display:flex;flex-direction:column;height:100%;background: #6275d5; background-color: #6275d5;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;color:#ffffff;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;">
              
              <!-- Top Cobalt Classic Navigation Toolbar -->
              <div id="help-toolbar" style="background-color:#ece9d8;border-bottom:1px solid #aca899;box-sizing:border-box;padding:3px 8px;height:34px;display:flex;align-items:center;justify-content:space-between;color:#0f172a;">
                <div style="display:flex;align-items:center;gap:4px;">
                  <button type="button" id="help-nav-back" style="display:flex;align-items:center;gap:4px;cursor:${currentArticleId ? "pointer" : "default"};padding:2px 8px;height:24px;border:1px solid ${currentArticleId ? "#7f9db9" : "#c5c2b8"};background-color:#ece9d8;color:${currentArticleId ? "#003399" : "#64748b"};font-family:DejaVu Sans,sans-serif;font-size:11px;font-weight:bold;box-sizing:border-box;">
                    <span style="display:inline-flex;align-items:center;opacity:${currentArticleId ? "1" : "0.55"};">${SVG_ICONS.back}</span>
                    <span>Back</span>
                  </button>
                  <button type="button" id="help-nav-home" style="display:flex;align-items:center;gap:4px;cursor:pointer;padding:2px 8px;height:24px;border:1px solid #c5c2b8;background-color:#ece9d8;color:#0f172a;font-family:DejaVu Sans,sans-serif;font-size:11px;box-sizing:border-box;">
                    <span style="display:inline-flex;align-items:center;">${SVG_ICONS.home}</span>
                    <span>Index</span>
                  </button>
                  <div style="height:18px;width:1px;background-color:#aca899;margin:0 2px;"></div>
                  <button type="button" id="help-nav-support" style="display:flex;align-items:center;gap:4px;cursor:pointer;padding:2px 8px;height:24px;border:1px solid #c5c2b8;background-color:#ece9d8;color:#0f172a;font-family:DejaVu Sans,sans-serif;font-size:11px;box-sizing:border-box;">
                    <span style="display:inline-flex;align-items:center;">${SVG_ICONS.xpInfo}</span>
                    <span>Support</span>
                  </button>
                </div>
                <div style="display:flex;align-items:center;gap:5px;">
                  <span style="font-family:DejaVu Sans,sans-serif;font-size:11px;font-weight:bold;color:#0a246a;">HR-OS</span>
                  <div style="width:16px;height:16px;display:flex;align-items:center;justify-content:center;">
                    ${SVG_ICONS.hrosStartCrest || SVG_ICONS.hrosCrest}
                  </div>
                </div>
              </div>

              <!-- Royal Blue Search Banner -->
              <div id="help-search-banner" style="background-color:#00339b;border-top:1px solid #3d95ff;border-bottom:1px solid #00236e;box-sizing:border-box;padding:6px 14px;height:44px;color:#ffffff;display:flex;align-items:center;gap:8px;">
                <span style="font-weight:bold;font-size:11.5px;font-family:DejaVu Sans,sans-serif;color:#ffffff;flex-shrink:0;">Search</span>
                <input id="help-search-input" type="text" value="${escapeHelpHtml(searchQuery)}" placeholder="Search documentation..." style="flex:1;max-width:250px;height:24px;border:1px solid #7f9db9;padding:0 7px;font-size:11px;background-color:#ffffff;color:#0f172a;outline:none;box-sizing:border-box;" />
                <button type="button" id="help-search-btn" style="min-width:40px;height:24px;background-color:#3c8d2f;color:#ffffff;border:1px solid #26611d;font-size:11px;font-weight:bold;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0 10px;box-sizing:border-box;">Go</button>
              </div>

              <!-- Main Content Body -->
              <div id="help-content-body" style="flex:1;display:flex;overflow:hidden;background: #6275d5; background-color: #6275d5;box-sizing:border-box;">
                ${currentArticleId ? renderArticleView(currentArticleId) : renderIndexView()}
              </div>

            </div>
          `;

          const tbEl = body.querySelector("#help-toolbar") as HTMLElement | null;
          if (tbEl) applySolidSurface(tbEl, "#ece9d8");
          const bannerEl = body.querySelector("#help-search-banner") as HTMLElement | null;
          if (bannerEl) applySolidSurface(bannerEl, "#00339b");
          const btnBack = body.querySelector("#help-nav-back") as HTMLElement;
          const btnHome = body.querySelector("#help-nav-home") as HTMLElement;
          const btnSupport = body.querySelector("#help-nav-support") as HTMLElement;
          if (btnBack) applySolidSurface(btnBack, "#ece9d8");
          if (btnHome) applySolidSurface(btnHome, "#ece9d8");
          if (btnSupport) applySolidSurface(btnSupport, "#ece9d8");
          const goEl = body.querySelector("#help-search-btn") as HTMLElement | null;
          if (goEl) applySolidSurface(goEl, "#3c8d2f");

          if (btnBack) {
            btnBack.onclick = () => {
              if (currentArticleId) {
                currentArticleId = null;
                renderView();
              }
            };
          }

          if (btnHome) {
            btnHome.onclick = () => {
              currentArticleId = null;
              searchQuery = "";
              renderView();
            };
          }

          if (btnSupport) {
            btnSupport.onclick = () => {
              AUDIO_ENGINE.playDing();
              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify("Help and Support", "HR-OS Kernel Documentation & Community Support", "info");
              }
            };
          }

          const searchInput = body.querySelector("#help-search-input") as HTMLInputElement;
          const searchBtn = body.querySelector("#help-search-btn") as HTMLElement;
          const contentBody = body.querySelector("#help-content-body") as HTMLElement;

          const bindArticleLinks = () => {
            body.querySelectorAll(".help-topic-link").forEach((link) => {
              (link as HTMLElement).onclick = (e) => {
                e.preventDefault();
                const artId = link.getAttribute("data-art");
                if (artId && ARTICLES[artId]) {
                  currentArticleId = artId;
                  AUDIO_ENGINE.playClick();
                  renderView();
                }
              };
            });

            const qtPane = body.querySelector("#help-quick-tasks") as HTMLElement | null;
            if (qtPane) applySolidSurface(qtPane, "#d8e2f8");
            body.querySelectorAll(".help-quick-app").forEach((el) => {
              const link = el as HTMLElement;
              link.onmouseover = () => {
                applySolidSurface(link, "#316ac5");
                link.style.color = "#ffffff";
              };
              link.onmouseout = () => {
                link.style.backgroundImage = "";
                link.style.backgroundColor = "transparent";
                link.style.color = "#0f2b5b";
              };
              link.onclick = (e) => {
                e.preventDefault();
                const targetAppId = link.getAttribute("data-app-id");
                if (targetAppId) {
                  AUDIO_ENGINE.playClick();
                  const apps = (typeof window !== "undefined" && Array.isArray(window.APPS)) ? window.APPS : [];
                  const targetApp = apps.find((a: AppDefinition) => a.id === targetAppId);
                  if (targetApp) targetApp.launch(wm);
                }
              };
            });

            const launchRelBtn = body.querySelector("#help-launch-related-btn") as HTMLElement | null;
            if (launchRelBtn) {
              launchRelBtn.onclick = () => {
                const targetAppId = launchRelBtn.getAttribute("data-app-id");
                if (targetAppId) {
                  const apps = (typeof window !== "undefined" && Array.isArray(window.APPS)) ? window.APPS : [];
                  const targetApp = apps.find((a: AppDefinition) => a.id === targetAppId);
                  if (targetApp) targetApp.launch(wm);
                }
              };
            }
          };

          const executeSearch = () => {
            if (searchInput) {
              searchQuery = searchInput.value.trim();
              currentArticleId = null;
              if (contentBody) {
                contentBody.innerHTML = renderIndexView();
                bindArticleLinks();
              } else {
                renderView();
              }
            }
          };

          if (searchBtn) searchBtn.onclick = executeSearch;
          if (searchInput) {
            searchInput.oninput = executeSearch;
            searchInput.onkeydown = (e) => {
              if (e.key === "Enter") executeSearch();
            };
          }
          bindArticleLinks();
        };

        const renderIndexView = () => {
          const articleKeys = Object.keys(ARTICLES).filter((k) => {
            if (!searchQuery) return true;
            const q = searchQuery.toLowerCase();
            const a = ARTICLES[k];
            const plainBody = a.bodyHtml.replace(/<[^>]*>/g, " ").toLowerCase();
            return a.title.toLowerCase().includes(q) || a.category.toLowerCase().includes(q) || plainBody.includes(q);
          });

          return `
            <div style="flex:1;min-width:0;padding:12px 14px;display:flex;flex-direction:column;gap:10px;background: #6275d5; background-color: #6275d5;color:#ffffff;box-sizing:border-box;border-right:1px solid #4f60b8;overflow-y:auto;overflow-x:hidden;">
              <div style="color:#ffffff;font-weight:bold;font-size:13px;font-family:DejaVu Sans,sans-serif;">
                ${searchQuery ? `Search Results for "${escapeHelpHtml(searchQuery)}" (${articleKeys.length})` : "Pick a Help topic"}
              </div>
              
              <div style="display:flex;gap:12px;min-width:0;">
                <div style="width:36px;height:36px;flex-shrink:0;margin-top:2px;display:flex;align-items:center;justify-content:center;">
                  ${SVG_ICONS.xpHelp}
                </div>
                <div style="display:flex;flex-direction:column;gap:6px;font-size:11px;flex:1;min-width:0;">
                  ${
                    articleKeys.length > 0
                      ? articleKeys.map((k) => `
                        <a href="#" class="help-topic-link" data-art="${k}" style="color:#003399;text-decoration:none;font-weight:bold;padding:4px 8px;border:1px solid #b8d0f1;border-radius: 0;background:#ffffff;cursor:pointer;display:flex;align-items:center;gap:6px;min-width:0;box-sizing:border-box;line-height:1.25;">
                          <span style="color:#64748b;display:inline-flex;align-items:center;flex-shrink:0;">${CHEVRON_RIGHT_SVG}</span>
                          <span style="min-width:0;white-space:normal;word-break:break-word;">${ARTICLES[k].title}</span>
                        </a>
                      `).join("")
                      : `<div style="color:#d8e2f8;">No articles matched your search.</div>`
                  }
                </div>
              </div>
            </div>

            <div id="help-quick-tasks" style="width:152px;flex-shrink:0;background-color:#d8e2f8;border-left:1px solid #b8d0f1;box-sizing:border-box;padding:12px 9px;display:flex;flex-direction:column;gap:6px;color:#0a246a;">
              <div style="font-weight:bold;color:#0a246a;font-size:11px;border-bottom:1px solid #b8d0f1;padding-bottom:4px;">Quick Tasks</div>
              <a href="#" class="help-quick-app" data-app-id="${AppId.Diagnostics}" style="color:#0f2b5b;text-decoration:none;font-size:10px;cursor:pointer;display:flex;align-items:center;gap:6px;padding:3px 4px;border-radius:1px;"><span style="width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.diagnostics}</span><span>System Diagnostics</span></a>
              <a href="#" class="help-quick-app" data-app-id="${AppId.NetworkStatus}" style="color:#0f2b5b;text-decoration:none;font-size:10px;cursor:pointer;display:flex;align-items:center;gap:6px;padding:3px 4px;border-radius:1px;"><span style="width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.network}</span><span>Network Status</span></a>
              <a href="#" class="help-quick-app" data-app-id="${AppId.Editor}" style="color:#0f2b5b;text-decoration:none;font-size:10px;cursor:pointer;display:flex;align-items:center;gap:6px;padding:3px 4px;border-radius:1px;"><span style="width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.editor}</span><span>Open HR-Code 6.0</span></a>
              <a href="#" class="help-quick-app" data-app-id="${AppId.Terminal}" style="color:#0f2b5b;text-decoration:none;font-size:10px;cursor:pointer;display:flex;align-items:center;gap:6px;padding:3px 4px;border-radius:1px;"><span style="width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.terminal}</span><span>Command Prompt</span></a>
              <a href="#" class="help-quick-app" data-app-id="${AppId.TaskMgr}" style="color:#0f2b5b;text-decoration:none;font-size:10px;cursor:pointer;display:flex;align-items:center;gap:6px;padding:3px 4px;border-radius:1px;"><span style="width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${SVG_ICONS.taskmgr}</span><span>Task Manager</span></a>
            </div>
          `;
        };

        const renderArticleView = (artId: string) => {
          const article = ARTICLES[artId] || ARTICLES.whats_new;
          const relatedAppMap: Record<string, { id: string; label: string }> = {
            whats_new: { id: AppId.Diagnostics, label: "Open System Diagnostics" },
            networking: { id: AppId.NetworkStatus, label: "Open Network Status" },
            hardware: { id: AppId.TaskMgr, label: "Open Task Manager" },
            terminal: { id: AppId.Terminal, label: "Launch Command Prompt" },
          };
          const rel = relatedAppMap[article.id] || relatedAppMap.whats_new;
          return `
            <div style="flex:1;background: #ffffff; background-color: #ffffff;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;color:#000000;padding:16px 20px;overflow-y:auto;font-family:DejaVu Sans,sans-serif;font-size:11.5px;">
              <div style="font-size:10px;color:#666;margin-bottom:4px;">${article.category}</div>
              <h2 style="color:#003399;margin-top:0;font-size:16px;border-bottom:1px solid #7f9db9;padding-bottom:6px;">${article.title}</h2>
              <div>${article.bodyHtml}</div>
              <div style="margin-top:12px;padding-top:8px;border-top:1px solid #e2e8f0;">
                <button id="help-launch-related-btn" data-app-id="${rel.id}" style="background:#ece9d8;border:1px solid #7f9db9;color:#003399;font-weight:bold;padding:4px 12px;font-family:DejaVu Sans,sans-serif;font-size:11px;cursor:pointer;display:inline-flex;align-items:center;gap:5px;">${CHEVRON_RIGHT_SVG}<span>${rel.label}</span></button>
              </div>
            </div>
          `;
        };

        renderView();
      },
    });
  },
};
