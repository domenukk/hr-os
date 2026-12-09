/**
 * HR-OS Minesweeper (minesweeper.elf)
 * ===================================
 * Classic Cobalt Minesweeper game with 3D beveled chrome,
 * LED digit displays, interactive smiley face states, flood fill,
 * multi-difficulty selection, and persistent high scores in ExFAT VFS.
 */

import { AppDefinition, AppId, StartMenuSlot, WINDOW_CLOSE_HOOKS, WindowManagerInterface, WindowState, escapeHtml } from "../core/types";
import { applySolidSurface, bgrSolidPngDataUri } from "../core/surface";
import { clampWindowToViewport } from "../core/window_gestures";
import { SVG_ICONS } from "../ui/icons";
import { AUDIO_ENGINE } from "../core/audio";

const MINESWEEPER_STYLE_ID = "hros-minesweeper-css";
const CELL_VIS_UNREVEALED = 0;
const CELL_VIS_FLAGGED = 1;
const CELL_VIS_MINE = 2;
const CELL_VIS_NUM_BASE = 10;

function ensureMinesweeperStyles(): void {
  if (typeof document === "undefined" || !document.head || document.getElementById(MINESWEEPER_STYLE_ID)) {
    return;
  }
  const grayUri = bgrSolidPngDataUri("#c0c0c0");
  const bgImg = grayUri ? `background-image:url("${grayUri}");background-repeat:repeat;` : "";
  const style = document.createElement("style");
  style.id = MINESWEEPER_STYLE_ID;
  style.textContent =
    `.mine-cell{padding:0;margin:0;text-align:center;vertical-align:middle;font-weight:bold;` +
    `font-size:11px;font-family:DejaVu Sans,sans-serif;cursor:pointer;user-select:none;box-sizing:border-box;` +
    `background-color:#c0c0c0;${bgImg}border:2px solid;border-color:#ffffff #7b7b7b #7b7b7b #ffffff;}` +
    `.mine-cell.is-open{border:1px solid #7b7b7b;}` +
    `.mine-cell.is-mine{background-color:#ef4444;background-image:none;border:1px solid #7f1d1d;}` +
    `.mine-n1{color:#0000ff;}.mine-n2{color:#008000;}.mine-n3{color:#ff0000;}.mine-n4{color:#000080;}` +
    `.mine-n5{color:#800000;}.mine-n6{color:#008080;}.mine-n7{color:#000000;}.mine-n8{color:#808080;}`;
  document.head.appendChild(style);
}

// Strongly typed constants
const MINESWEEPER_APP_ID = AppId.Minesweeper;
const MINESWEEPER_TITLE = "Minesweeper";
const HIGH_SCORES_PATH = "/etc/minesweeper.ini";

export type MineDifficulty = "beginner" | "intermediate" | "expert";

interface DifficultyDef {
  name: string;
  rows: number;
  cols: number;
  mines: number;
  winWidth: number;
  winHeight: number;
}

const DIFFICULTIES: Record<MineDifficulty, DifficultyDef> = {
  beginner: { name: "Beginner", rows: 9, cols: 9, mines: 10, winWidth: 268, winHeight: 295 },
  intermediate: { name: "Intermediate", rows: 16, cols: 16, mines: 40, winWidth: 332, winHeight: 420 },
  expert: { name: "Expert", rows: 16, cols: 30, mines: 99, winWidth: 584, winHeight: 420 },
};

export interface HighScoreEntry {
  time: number;
  name: string;
}

export interface HighScores {
  beginner: HighScoreEntry;
  intermediate: HighScoreEntry;
  expert: HighScoreEntry;
}

const DEFAULT_SCORES: HighScores = {
  beginner: { time: 99, name: "Anonymous" },
  intermediate: { time: 99, name: "Anonymous" },
  expert: { time: 999, name: "Anonymous" },
};

function cloneDefaultScores(): HighScores {
  return {
    beginner: { ...DEFAULT_SCORES.beginner },
    intermediate: { ...DEFAULT_SCORES.intermediate },
    expert: { ...DEFAULT_SCORES.expert },
  };
}

export function normalizeBestTimeSeconds(rawTime: unknown, fallback: number): number {
  if (rawTime === null || rawTime === undefined || rawTime === "" || typeof rawTime === "boolean") {
    return fallback;
  }
  const num = typeof rawTime === "number" ? rawTime : Number(rawTime);
  return Number.isFinite(num) && num >= 0 ? Math.floor(num) : fallback;
}

export function recordBestTime(
  scores: HighScores,
  difficulty: MineDifficulty,
  timeSeconds: number,
  playerName: string = "CosmoPilot"
): boolean {
  if (!Number.isFinite(timeSeconds) || timeSeconds < 0) return false;
  const normalized = Math.floor(timeSeconds);
  const currentBest = normalizeBestTimeSeconds(scores[difficulty]?.time, DEFAULT_SCORES[difficulty].time);
  if (normalized < currentBest) {
    scores[difficulty] = { time: normalized, name: playerName };
    return true;
  }
  return false;
}

const SVG_BOMB = SVG_ICONS.mineBomb;
const SVG_FLAG = SVG_ICONS.mineFlag;

const FACE_SVGS = {
  idle: SVG_ICONS.mineFaceIdle,
  press: SVG_ICONS.mineFacePress,
  win: SVG_ICONS.mineFaceWin,
  loss: SVG_ICONS.mineFaceLoss,
};

export const MinesweeperApp: AppDefinition = {
  id: MINESWEEPER_APP_ID,
  name: "Minesweeper",
  subtitle: "Classic Game",
  binaryPath: "/bin/minesweeper.elf",
  iconSvg: SVG_ICONS.xpMinesweeper,
  windowIconSvg: SVG_ICONS.minesweeper,
  iconBg: "transparent",
  category: "Games",
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: "Minesweeper",
  desktopShortcut: false,
  desktopShortcutLabel: "Minesweeper",
  cliAliases: ["minesweeper", "minesweeper.elf", "mines"],
  hotkeys: ["F10", "f10", "0", "Digit0", "Numpad0"],
  ctrlAltShortcut: "g",
  launch: (wm: WindowManagerInterface) => {
    const existing = wm.getWindow(MINESWEEPER_APP_ID);
    if (existing && existing.contentRendered) {
      wm.focusWindow(MINESWEEPER_APP_ID);
      return;
    }

    AUDIO_ENGINE.playClick();

    let curDifficulty: MineDifficulty = "beginner";
    let scores: HighScores = cloneDefaultScores();

    // Load persistent scores
    const loadScores = () => {
      try {
        const hostSdk = window.hrOs;
        if (hostSdk && hostSdk.fs && typeof hostSdk.fs.readFile === "function") {
          const content = hostSdk.fs.readFile(HIGH_SCORES_PATH);
          if (content) {
            const parsed = JSON.parse(content) as Partial<Record<MineDifficulty, Partial<HighScoreEntry>>>;
            for (const lvl of ["beginner", "intermediate", "expert"] as const) {
              const entry = parsed[lvl];
              if (entry && typeof entry === "object") {
                scores[lvl] = {
                  time: normalizeBestTimeSeconds(entry.time, DEFAULT_SCORES[lvl].time),
                  name: typeof entry.name === "string" && entry.name.trim() ? entry.name : DEFAULT_SCORES[lvl].name,
                };
              }
            }
          }
        }
      } catch (err) {
        console.debug("[Minesweeper] Using default high scores:", err);
      }
    };

    const saveScores = () => {
      try {
        const hostSdk = window.hrOs;
        if (hostSdk && hostSdk.fs && typeof hostSdk.fs.writeFile === "function") {
          hostSdk.fs.writeFile(HIGH_SCORES_PATH, JSON.stringify(scores));
        }
      } catch (err) {
        console.warn("[Minesweeper] Failed to save high scores:", err);
      }
    };

    loadScores();

    const diff: DifficultyDef = { ...DIFFICULTIES[curDifficulty] };

    wm.openWindow({
      id: MINESWEEPER_APP_ID,
      title: MINESWEEPER_TITLE,
      iconSvg: SVG_ICONS.minesweeper,
      width: diff.winWidth,
      height: diff.winHeight,
      x: Math.max(40, Math.floor((window.innerWidth - diff.winWidth) / 2)),
      y: Math.max(40, Math.floor((window.innerHeight - diff.winHeight) / 2)),
      contentRenderer: (body: HTMLElement, winState: WindowState) => {
        body.style.background = '#c0c0c0';
        body.style.backgroundColor = '#c0c0c0';
        body.style.color = '#111827';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '2px outset #ffffff';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';
        
        let grid: { mine: boolean; revealed: boolean; flagged: boolean; count: number }[][] = [];
        let gameOver = false;
        let gameWon = false;
        let timerStarted = false;
        let timerSeconds = 0;
        let timerInterval: ReturnType<typeof setInterval> | null = null;
        let remainingMines = diff.mines;

        body.innerHTML = `
          <div class="minesweeper-container" style="background-color:#c0c0c0;color:#111827;border:2px outset #ffffff;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;height:100%;display:flex;flex-direction:column;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;">
            <!-- Menu Bar -->
            <div style="display:flex;gap:12px;padding:2px 8px;border:1px solid #ece9d8;border-bottom:1px solid #808080;border-radius: 0;box-shadow: none;box-sizing:border-box;background-color:#ece9d8;color:#111827;position:relative;">
              <div id="mine-menu-game" style="cursor:pointer;position:relative;color:#111827;">
                <u>G</u>ame
                <div id="mine-game-dropdown" style="display:none;position:absolute;top:18px;left:0;background-color:#ffffff;color:#111827;border:1px solid #7f9db9;box-sizing:border-box;box-shadow: none;min-width:140px;z-index:999;padding:2px 0;">
                  <div class="mine-dropdown-item" id="mine-act-new" style="padding:3px 12px;cursor:pointer;color:#111827;">New <span style="float:right;color:#64748b;">F2</span></div>
                  <div style="height:1px;background:#e5e7eb;margin:2px 0;"></div>
                  <div class="mine-dropdown-item" id="mine-act-beginner" style="padding:3px 12px;cursor:pointer;color:#111827;">&#10003; Beginner (9x9)</div>
                  <div class="mine-dropdown-item" id="mine-act-intermediate" style="padding:3px 12px;cursor:pointer;color:#111827;">Intermediate (16x16)</div>
                  <div class="mine-dropdown-item" id="mine-act-expert" style="padding:3px 12px;cursor:pointer;color:#111827;">Expert (16x30)</div>
                  <div class="mine-dropdown-item" id="mine-act-scores" style="padding:3px 12px;cursor:pointer;color:#111827;">Best Times...</div>
                  <div style="height:1px;background:#e5e7eb;margin:2px 0;"></div>
                  <div class="mine-dropdown-item" id="mine-act-exit" style="padding:3px 12px;cursor:pointer;color:#111827;">Exit</div>
                </div>
              </div>
              <div id="mine-menu-help" style="cursor:pointer;position:relative;color:#111827;">
                <u>H</u>elp
                <div id="mine-help-dropdown" style="display:none;position:absolute;top:18px;left:0;background-color:#ffffff;color:#111827;border:1px solid #7f9db9;box-sizing:border-box;box-shadow: none;min-width:130px;z-index:999;padding:2px 0;">
                  <div class="mine-dropdown-item" id="mine-act-about" style="padding:3px 12px;cursor:pointer;color:#111827;">About Minesweeper</div>
                </div>
              </div>
            </div>

            <!-- Outer Beveled Container -->
            <div style="flex:1;padding:6px;border:3px solid;border-color:#ffffff #808080 #808080 #ffffff;border-radius: 0;box-shadow: none;display:flex;flex-direction:column;gap:6px;box-sizing:border-box;background-color:#c0c0c0;">
              
              <!-- Header Bar (LEDs + Smiley) -->
              <div style="border:2px solid;border-color:#808080 #ffffff #ffffff #808080;border-radius: 0;box-shadow: none;padding:4px 7px;display:flex;justify-content:space-between;align-items:center;background-color:#c0c0c0;box-sizing:border-box;">
                <!-- Mine Counter LED -->
                <div id="mine-led-counter" style="background-color:#000000;border:1px solid #000000;box-sizing:border-box;color:#ff0000;font-family:monospace;font-size:15px;font-weight:bold;font-variant-numeric:tabular-nums;padding:1px 4px;border-radius: 0;width:46px;text-align:right;letter-spacing:1px;">
                  010
                </div>

                <!-- Smiley & Touch Flag-Mode Toggle -->
                <div style="display:flex;align-items:center;gap:4px;">
                  <div id="mine-smiley-btn" title="New Game" style="width:26px;height:26px;border:2px solid;border-color:#ffffff #7b7b7b #7b7b7b #ffffff;background-color:#c0c0c0;border-radius: 0;display:flex;align-items:center;justify-content:center;cursor:pointer;box-sizing:border-box;">
                    ${FACE_SVGS.idle}
                  </div>
                  <div id="mine-flag-mode-btn" title="Toggle Flag Mode (touch/right-click)" style="width:26px;height:26px;border:2px solid;border-color:#ffffff #7b7b7b #7b7b7b #ffffff;background-color:#c0c0c0;border-radius: 0;display:flex;align-items:center;justify-content:center;cursor:pointer;box-sizing:border-box;">
                    ${SVG_FLAG}
                  </div>
                </div>

                <!-- Timer LED -->
                <div id="mine-led-timer" style="background-color:#000000;border:1px solid #000000;box-sizing:border-box;color:#ff0000;font-family:monospace;font-size:15px;font-weight:bold;font-variant-numeric:tabular-nums;padding:1px 4px;border-radius: 0;width:46px;text-align:right;letter-spacing:1px;">
                  000
                </div>
              </div>

              <!-- Minefield Grid Table -->
              <table id="mine-grid-table" style="border-collapse:collapse;border:3px solid;border-color:#808080 #ffffff #ffffff #808080;border-radius: 0;box-shadow: none;width:162px;height:162px;background-color:#c0c0c0;margin:0 auto;box-sizing:border-box;">
                <tbody id="mine-grid-tbody"></tbody>
              </table>
            </div>
          </div>
        `;

        ensureMinesweeperStyles();
        const ledCounter = body.querySelector("#mine-led-counter") as HTMLElement;
        const ledTimer = body.querySelector("#mine-led-timer") as HTMLElement;
        if (ledCounter) applySolidSurface(ledCounter, "#000000");
        if (ledTimer) applySolidSurface(ledTimer, "#000000");
        const smileyBtn = body.querySelector("#mine-smiley-btn") as HTMLElement;
        const flagModeBtn = body.querySelector("#mine-flag-mode-btn") as HTMLElement | null;
        const gridTable = body.querySelector("#mine-grid-table") as HTMLElement;
        const gridTbody = body.querySelector("#mine-grid-tbody") as HTMLElement;
        const gameDropdown = body.querySelector("#mine-game-dropdown") as HTMLElement;
        const helpDropdown = body.querySelector("#mine-help-dropdown") as HTMLElement;
        let flagModeActive = false;
        let cellEls: HTMLTableCellElement[] = [];
        let cellVis: Uint8Array = new Uint8Array(0);
        let builtRows = 0;
        let builtCols = 0;
        let builtCellPx = 0;

        if (flagModeBtn) {
          flagModeBtn.onclick = (ev: MouseEvent) => {
            ev.stopPropagation();
            flagModeActive = !flagModeActive;
            flagModeBtn.style.borderColor = flagModeActive
              ? "#7b7b7b #ffffff #ffffff #7b7b7b"
              : "#ffffff #7b7b7b #7b7b7b #ffffff";
            flagModeBtn.style.backgroundColor = flagModeActive ? "#dbeafe" : "#c0c0c0";
          };
        }

        const updateLEDs = () => {
          if (ledCounter) {
            const countStr = Math.max(0, remainingMines).toString().padStart(3, "0");
            ledCounter.textContent = countStr;
          }
          if (ledTimer) {
            const timeStr = Math.min(999, timerSeconds).toString().padStart(3, "0");
            ledTimer.textContent = timeStr;
          }
        };

        const startTimer = () => {
          if (timerStarted) return;
          timerStarted = true;
          timerInterval = setInterval(() => {
            if (!gameOver && !gameWon) {
              timerSeconds++;
              updateLEDs();
            }
          }, 1000);
        };

        const showBestTimesDialog = () => {
          if (typeof document !== "undefined" && typeof document.getElementById === "function") {
            document.getElementById("mine-best-times-modal")?.remove();
          }
          const modal = document.createElement("div");
          modal.id = "mine-best-times-modal";
          modal.style.cssText = `
            position: fixed;
            inset: 0;
            background: rgba(15, 23, 42, 0.55);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 999999;
            font-family: DejaVu Sans, sans-serif;
            font-size: 11px;
            color: #111827;
          `;
          modal.innerHTML = `
            <div style="width:240px;background:#ece9d8;color:#111827;border:2px solid #003c74;border-radius: 0;box-shadow: none;padding:12px;">
              <div style="font-weight:bold;color:#0a246a;margin-bottom:8px;font-size:12px;">Fastest Mine Sweepers</div>
              <div style="background:#fff;border:1px solid #7f9db9;padding:8px;display:flex;flex-direction:column;gap:4px;font-size:11px;font-variant-numeric:tabular-nums;">
                <div style="display:flex;justify-content:space-between;"><span>Beginner:</span><span style="font-weight:bold;">${normalizeBestTimeSeconds(scores.beginner.time, DEFAULT_SCORES.beginner.time)}s</span><span>${escapeHtml(scores.beginner.name)}</span></div>
                <div style="display:flex;justify-content:space-between;"><span>Intermediate:</span><span style="font-weight:bold;">${normalizeBestTimeSeconds(scores.intermediate.time, DEFAULT_SCORES.intermediate.time)}s</span><span>${escapeHtml(scores.intermediate.name)}</span></div>
                <div style="display:flex;justify-content:space-between;"><span>Expert:</span><span style="font-weight:bold;">${normalizeBestTimeSeconds(scores.expert.time, DEFAULT_SCORES.expert.time)}s</span><span>${escapeHtml(scores.expert.name)}</span></div>
              </div>
              <div style="display:flex;justify-content:space-between;margin-top:10px;">
                <button id="scores-reset-btn" style="min-width:70px;height:22px;border:1px solid #7f9db9;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;">Reset Scores</button>
                <button id="scores-close-btn" style="min-width:60px;height:22px;border:1px solid #7f9db9;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-weight:500;box-shadow: none;">OK</button>
              </div>
            </div>
          `;
          modal.onclick = (ev: MouseEvent) => {
            if (ev.target === modal) modal.remove();
          };
          document.body.appendChild(modal);

          const resetBtn = modal.querySelector("#scores-reset-btn") as HTMLElement;
          if (resetBtn) {
            resetBtn.onclick = () => {
              scores = cloneDefaultScores();
              saveScores();
              modal.remove();
              showBestTimesDialog();
            };
          }

          const closeBtn = modal.querySelector("#scores-close-btn") as HTMLElement;
          if (closeBtn) closeBtn.onclick = () => modal.remove();
        };

        const recomputeNeighborCounts = () => {
          for (let r = 0; r < diff.rows; r++) {
            for (let c = 0; c < diff.cols; c++) {
              if (grid[r][c].mine) {
                grid[r][c].count = 0;
                continue;
              }
              let cnt = 0;
              for (let dr = -1; dr <= 1; dr++) {
                for (let dc = -1; dc <= 1; dc++) {
                  const nr = r + dr;
                  const nc = c + dc;
                  if (nr >= 0 && nr < diff.rows && nc >= 0 && nc < diff.cols && grid[nr][nc].mine) {
                    cnt++;
                  }
                }
              }
              grid[r][c].count = cnt;
            }
          }
        };

        let curFace: keyof typeof FACE_SVGS = "idle";
        const setSmileyFace = (next: keyof typeof FACE_SVGS, force: boolean = false): void => {
          if ((!force && curFace === next) || !smileyBtn) return;
          curFace = next;
          smileyBtn.innerHTML = FACE_SVGS[next];
        };

        const initGame = () => {
          if (timerInterval) clearInterval(timerInterval);
          gameOver = false;
          gameWon = false;
          timerStarted = false;
          timerSeconds = 0;
          remainingMines = diff.mines;
          setSmileyFace("idle", true);
          updateLEDs();

          grid = [];
          for (let r = 0; r < diff.rows; r++) {
            grid[r] = [];
            for (let c = 0; c < diff.cols; c++) {
              grid[r][c] = { mine: false, revealed: false, flagged: false, count: 0 };
            }
          }

          // Randomly place mines
          let placed = 0;
          while (placed < diff.mines) {
            const rr = Math.floor(Math.random() * diff.rows);
            const cc = Math.floor(Math.random() * diff.cols);
            if (!grid[rr][cc].mine) {
              grid[rr][cc].mine = true;
              placed++;
            }
          }

          recomputeNeighborCounts();
          renderGrid();
        };

        const floodRevealSafe = (sr: number, sc: number): void => {
          const stack: Array<[number, number]> = [[sr, sc]];
          while (stack.length > 0) {
            const popped = stack.pop();
            if (!popped) continue;
            const [cr, cc] = popped;
            if (cr < 0 || cr >= diff.rows || cc < 0 || cc >= diff.cols) continue;
            const target = grid[cr][cc];
            if (target.revealed || target.flagged || target.mine) continue;
            target.revealed = true;
            if (target.count === 0) {
              for (let dr = -1; dr <= 1; dr++) {
                for (let dc = -1; dc <= 1; dc++) {
                  if (dr !== 0 || dc !== 0) stack.push([cr + dr, cc + dc]);
                }
              }
            }
          }
        };

        const revealCell = (r: number, c: number) => {
          if (r < 0 || r >= diff.rows || c < 0 || c >= diff.cols) return;
          const cell = grid[r][c];
          if (cell.revealed || cell.flagged || gameOver || gameWon) return;

          // First-click safety: relocate mine if first click hits a mine
          if (!timerStarted && cell.mine) {
            cell.mine = false;
            outer: for (let rr = 0; rr < diff.rows; rr++) {
              for (let cc = 0; cc < diff.cols; cc++) {
                if ((rr !== r || cc !== c) && !grid[rr][cc].mine) {
                  grid[rr][cc].mine = true;
                  break outer;
                }
              }
            }
            recomputeNeighborCounts();
          }

          startTimer();

          if (cell.mine) {
            cell.revealed = true;
            gameOver = true;
            setSmileyFace("loss");
            AUDIO_ENGINE.playError();
            if (timerInterval) clearInterval(timerInterval);

            for (let rr = 0; rr < diff.rows; rr++) {
              for (let cc = 0; cc < diff.cols; cc++) {
                if (grid[rr][cc].mine) grid[rr][cc].revealed = true;
              }
            }
            renderGrid();
            return;
          }

          AUDIO_ENGINE.playClick();
          floodRevealSafe(r, c);

          let unrevealedSafe = 0;
          for (let rr = 0; rr < diff.rows; rr++) {
            for (let cc = 0; cc < diff.cols; cc++) {
              if (!grid[rr][cc].mine && !grid[rr][cc].revealed) unrevealedSafe++;
            }
          }

          if (unrevealedSafe === 0) {
            gameWon = true;
            setSmileyFace("win");
            AUDIO_ENGINE.playDing();
            if (timerInterval) clearInterval(timerInterval);
            remainingMines = 0;
            updateLEDs();

            // Check high score (0 seconds is a valid best time)
            if (recordBestTime(scores, curDifficulty, timerSeconds, "CosmoPilot")) {
              saveScores();
              showBestTimesDialog();
            }

            const hostSdk = window.hrOs;
            if (hostSdk && hostSdk.ui) {
              hostSdk.ui.notify("Minesweeper", `Victory! Swept all mines in ${timerSeconds} seconds.`, "success");
            }
          }

          renderGrid();
        };

        const computeCellPx = (): number => {
          return 18;
        };

        const toggleFlagAt = (r: number, c: number): void => {
          const cell = grid[r]?.[c];
          if (!cell || cell.revealed || gameOver || gameWon) return;
          cell.flagged = !cell.flagged;
          remainingMines += cell.flagged ? -1 : 1;
          updateLEDs();
          renderGrid();
        };

        const chordCellAt = (r: number, c: number): void => {
          const cell = grid[r]?.[c];
          if (!cell || !cell.revealed || cell.count <= 0 || gameOver || gameWon) return;
          let adjFlags = 0;
          for (let dr = -1; dr <= 1; dr++) {
            for (let dc = -1; dc <= 1; dc++) {
              const nr = r + dr;
              const nc = c + dc;
              if (nr >= 0 && nr < diff.rows && nc >= 0 && nc < diff.cols && grid[nr][nc].flagged) {
                adjFlags++;
              }
            }
          }
          if (adjFlags === cell.count) {
            for (let dr = -1; dr <= 1; dr++) {
              for (let dc = -1; dc <= 1; dc++) {
                const nr = r + dr;
                const nc = c + dc;
                if (nr >= 0 && nr < diff.rows && nc >= 0 && nc < diff.cols && !grid[nr][nc].flagged && !grid[nr][nc].revealed) {
                  revealCell(nr, nc);
                }
              }
            }
          }
        };

        const cellCoordsFromEvent = (ev: Event): [number, number] | null => {
          const raw = ev.target as HTMLElement | null;
          const td = raw && typeof raw.closest === "function" ? (raw.closest("td.mine-cell") as HTMLElement | null) : raw;
          if (!td || typeof td.getAttribute !== "function") return null;
          const r = parseInt(td.getAttribute("data-r") || "", 10);
          const c = parseInt(td.getAttribute("data-c") || "", 10);
          return Number.isInteger(r) && Number.isInteger(c) ? [r, c] : null;
        };

        if (gridTbody) {
          gridTbody.onmousedown = (e: MouseEvent) => {
            const coords = cellCoordsFromEvent(e);
            if (!coords) return;
            const cell = grid[coords[0]]?.[coords[1]];
            if (e.button === 0 && cell && !cell.revealed && !gameOver && !gameWon) {
              setSmileyFace("press");
            }
          };
          gridTbody.onmouseup = () => {
            if (!gameOver && !gameWon) {
              setSmileyFace("idle");
            }
          };
          gridTbody.onclick = (e: MouseEvent) => {
            const coords = cellCoordsFromEvent(e);
            if (!coords) return;
            if (flagModeActive) {
              toggleFlagAt(coords[0], coords[1]);
              return;
            }
            const cell = grid[coords[0]]?.[coords[1]];
            if (cell && !cell.flagged) revealCell(coords[0], coords[1]);
          };
          gridTbody.ondblclick = (e: MouseEvent) => {
            const coords = cellCoordsFromEvent(e);
            if (coords) chordCellAt(coords[0], coords[1]);
          };
          gridTbody.oncontextmenu = (e: MouseEvent) => {
            e.preventDefault();
            e.stopPropagation();
            const coords = cellCoordsFromEvent(e);
            if (coords) toggleFlagAt(coords[0], coords[1]);
          };
        }

        const renderGrid = () => {
          if (!gridTbody) return;
          const cellPx = computeCellPx();
          const total = diff.rows * diff.cols;
          if (builtRows !== diff.rows || builtCols !== diff.cols || builtCellPx !== cellPx || cellEls.length !== total) {
            builtRows = diff.rows;
            builtCols = diff.cols;
            builtCellPx = cellPx;
            cellEls = new Array<HTMLTableCellElement>(total);
            cellVis = new Uint8Array(total);
            cellVis.fill(255);
            if (gridTable) {
              gridTable.style.width = `${diff.cols * cellPx}px`;
              gridTable.style.height = `${diff.rows * cellPx}px`;
            }
            const frag = typeof document.createDocumentFragment === "function"
              ? document.createDocumentFragment()
              : null;
            if (!frag) {
              gridTbody.innerHTML = "";
            }
            const sizeCss = `width:${cellPx}px;height:${cellPx}px;`;
            for (let r = 0; r < diff.rows; r++) {
              const tr = document.createElement("tr");
              tr.style.cssText = `height:${cellPx}px;margin:0;padding:0;`;
              for (let c = 0; c < diff.cols; c++) {
                const td = document.createElement("td");
                td.className = "mine-cell";
                td.setAttribute("data-r", `${r}`);
                td.setAttribute("data-c", `${c}`);
                td.style.cssText = sizeCss;
                cellEls[r * diff.cols + c] = td;
                tr.appendChild(td);
              }
              if (frag) {
                frag.appendChild(tr);
              } else {
                gridTbody.appendChild(tr);
              }
            }
            if (frag) {
              gridTbody.innerHTML = "";
              gridTbody.appendChild(frag);
            }
          }

          for (let r = 0; r < diff.rows; r++) {
            const rowBase = r * diff.cols;
            for (let c = 0; c < diff.cols; c++) {
              const idx = rowBase + c;
              const cell = grid[r][c];
              const nextVis = cell.revealed
                ? (cell.mine ? CELL_VIS_MINE : CELL_VIS_NUM_BASE + cell.count)
                : (cell.flagged ? CELL_VIS_FLAGGED : CELL_VIS_UNREVEALED);
              if (cellVis[idx] === nextVis) continue;
              cellVis[idx] = nextVis;
              const td = cellEls[idx];
              if (nextVis === CELL_VIS_MINE) {
                td.className = "mine-cell is-mine";
                td.innerHTML = SVG_BOMB;
              } else if (nextVis >= CELL_VIS_NUM_BASE) {
                const cnt = nextVis - CELL_VIS_NUM_BASE;
                td.className = cnt > 0 ? `mine-cell is-open mine-n${cnt}` : "mine-cell is-open";
                td.textContent = cnt > 0 ? `${cnt}` : "";
              } else if (nextVis === CELL_VIS_FLAGGED) {
                td.className = "mine-cell";
                td.innerHTML = SVG_FLAG;
              } else {
                td.className = "mine-cell";
                td.textContent = "";
              }
            }
          }
        };

        // Menu Dropdown Handlers
        const menuGame = body.querySelector("#mine-menu-game") as HTMLElement;
        const menuHelp = body.querySelector("#mine-menu-help") as HTMLElement;

        if (menuGame && gameDropdown) {
          menuGame.onclick = (e) => {
            e.stopPropagation();
            gameDropdown.style.display = gameDropdown.style.display === "block" ? "none" : "block";
            if (helpDropdown) helpDropdown.style.display = "none";
          };
        }

        if (menuHelp && helpDropdown) {
          menuHelp.onclick = (e) => {
            e.stopPropagation();
            helpDropdown.style.display = helpDropdown.style.display === "block" ? "none" : "block";
            if (gameDropdown) gameDropdown.style.display = "none";
          };
        }

        body.oncontextmenu = (e) => {
          e.preventDefault();
          e.stopPropagation();
        };
        body.onclick = () => {
          if (gameDropdown) gameDropdown.style.display = "none";
          if (helpDropdown) helpDropdown.style.display = "none";
        };

        body.querySelectorAll(".mine-dropdown-item").forEach((item) => {
          const el = item as HTMLElement;
          el.onmouseenter = () => { el.style.background = "#316ac5"; el.style.color = "#ffffff"; };
          el.onmouseleave = () => { el.style.background = "transparent"; el.style.color = "#111827"; };
        });

        const actNew = body.querySelector("#mine-act-new") as HTMLElement;
        const actBeginner = body.querySelector("#mine-act-beginner") as HTMLElement;
        const actIntermediate = body.querySelector("#mine-act-intermediate") as HTMLElement;
        const actExpert = body.querySelector("#mine-act-expert") as HTMLElement;
        const actScores = body.querySelector("#mine-act-scores") as HTMLElement;
        const actExit = body.querySelector("#mine-act-exit") as HTMLElement;
        const actAbout = body.querySelector("#mine-act-about") as HTMLElement;

        const switchDifficulty = (mode: "beginner" | "intermediate" | "expert") => {
          curDifficulty = mode;
          const d = DIFFICULTIES[mode];
          diff.name = d.name;
          diff.rows = d.rows;
          diff.cols = d.cols;
          diff.mines = d.mines;
          diff.winWidth = d.winWidth;
          diff.winHeight = d.winHeight;
          if (actBeginner) actBeginner.textContent = `${mode === "beginner" ? "✓ " : ""}Beginner (9x9)`;
          if (actIntermediate) actIntermediate.textContent = `${mode === "intermediate" ? "✓ " : ""}Intermediate (16x16)`;
          if (actExpert) actExpert.textContent = `${mode === "expert" ? "✓ " : ""}Expert (16x30)`;
          const w = wm.getWindow(MINESWEEPER_APP_ID);
          if (w && w.element) {
            const vw = typeof window !== "undefined" && window.innerWidth ? window.innerWidth : 800;
            const vh = typeof window !== "undefined" && window.innerHeight ? window.innerHeight : 600;
            const clamped = clampWindowToViewport(w.x, w.y, d.winWidth, d.winHeight, vw, vh);
            w.width = d.winWidth;
            w.height = d.winHeight;
            w.x = clamped.x;
            w.y = clamped.y;
            w.element.style.width = `${d.winWidth}px`;
            w.element.style.height = `${d.winHeight}px`;
            w.element.style.left = `${clamped.x}px`;
            w.element.style.top = `${clamped.y}px`;
          }
          initGame();
        };

        if (actNew) actNew.onclick = () => initGame();
        if (actBeginner) actBeginner.onclick = () => switchDifficulty("beginner");
        if (actIntermediate) actIntermediate.onclick = () => switchDifficulty("intermediate");
        if (actExpert) actExpert.onclick = () => switchDifficulty("expert");
        if (actScores) actScores.onclick = () => showBestTimesDialog();
        if (actExit) actExit.onclick = () => wm.closeWindow(MINESWEEPER_APP_ID);
        if (actAbout) {
          actAbout.onclick = () => {
            AUDIO_ENGINE.playDing();
            const hostSdk = window.hrOs;
            if (hostSdk && hostSdk.ui) {
              hostSdk.ui.notify("About Minesweeper", "HR-OS Minesweeper (minesweeper.elf) for bare-metal Servo WebEngine", "info");
            }
          };
        }

        smileyBtn.onclick = () => {
          AUDIO_ENGINE.playClick();
          initGame();
        };

        initGame();
        const onMineResize = (): void => {
          if (ledCounter) applySolidSurface(ledCounter, "#000000");
          if (ledTimer) applySolidSurface(ledTimer, "#000000");
          renderGrid();
        };
        if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
          window.addEventListener("resize", onMineResize);
        }

        const onMineKeyDown = (e: KeyboardEvent): void => {
          if (e.defaultPrevented) return;
          if (!e.ctrlKey && !e.altKey && !e.metaKey && (e.key === "Escape" || e.key === "Esc")) {
            const openModal =
              typeof document !== "undefined" && typeof document.getElementById === "function"
                ? document.getElementById("mine-best-times-modal")
                : null;
            if (openModal) {
              e.preventDefault();
              e.stopPropagation();
              openModal.remove();
              return;
            }
            if (gameDropdown && gameDropdown.style.display === "block") {
              e.preventDefault();
              gameDropdown.style.display = "none";
              return;
            }
            if (helpDropdown && helpDropdown.style.display === "block") {
              e.preventDefault();
              helpDropdown.style.display = "none";
              return;
            }
          }
          if (
            !e.altKey &&
            !e.ctrlKey &&
            !e.metaKey &&
            e.key === "F2" &&
            wm.getActiveWindow()?.id === MINESWEEPER_APP_ID
          ) {
            e.preventDefault();
            e.stopPropagation();
            if (gameDropdown) gameDropdown.style.display = "none";
            if (helpDropdown) helpDropdown.style.display = "none";
            AUDIO_ENGINE.playClick();
            initGame();
          }
        };
        if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
          window.addEventListener("keydown", onMineKeyDown);
        }

        let cleanedUp = false;
        const cleanupMinesweeper = (): void => {
          if (cleanedUp) return;
          cleanedUp = true;
          if (timerInterval) {
            clearInterval(timerInterval);
            timerInterval = null;
          }
          if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
            window.removeEventListener("keydown", onMineKeyDown);
            window.removeEventListener("resize", onMineResize);
          }
          if (typeof document !== "undefined" && typeof document.getElementById === "function") {
            document.getElementById("mine-best-times-modal")?.remove();
          }
        };

        WINDOW_CLOSE_HOOKS.set(winState.element, cleanupMinesweeper);
        const origClose = winState.onClose;
        winState.onClose = (w: WindowState) => {
          cleanupMinesweeper();
          if (origClose) origClose(w);
        };
      },
    });
  },
};
