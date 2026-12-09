//! Interactive `#![no_std]` HR-OS Cobalt Desktop compositor for Android AVF / pKVM displays.
//!
//! Renders an `800x600` 32-bit desktop with hardware-style window chrome, live pKVM/EL0t
//! microkernel telemetry, rolling `HR> ` serial terminal pane, live Wi-Fi network & HTTP
//! fetcher card, animated software-shaded 3D RGB triangle widget, clickable quick-action
//! toolbar buttons, taskbar, and pointer cursor using `crate::font8x16`.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::font8x16::FONT_8X16;

pub const DESKTOP_W: usize = 800;
pub const DESKTOP_H: usize = 600;
const TASKBAR_H: usize = 34;

const COL_SKY_TOP: u32 = 0x001D_4E89;
const COL_SKY_BOT: u32 = 0x003A_6EA5;
const COL_TASKBAR: u32 = 0x001E_48B8;
const COL_START: u32 = 0x002E_8B3A;
const COL_WIN_BG: u32 = 0x00F2_F4F8;
const COL_WIN_BORDER: u32 = 0x001B_3B73;
const COL_TITLE_ACTIVE: u32 = 0x0024_5EDB;
const COL_TITLE_SECOND: u32 = 0x002E_64B4;
const COL_TERM_BG: u32 = 0x000E_1420;
const COL_TERM_FG: u32 = 0x00C8_F4D0;
const COL_TERM_ACCENT: u32 = 0x007C_D4FD;
const COL_TEXT_DARK: u32 = 0x0018_2230;
const COL_TEXT_MUTED: u32 = 0x004B_5A70;
const COL_WHITE: u32 = 0x00FF_FFFF;
const COL_BTN_BG: u32 = 0x00E2_E8F0;
const COL_BTN_ACTIVE: u32 = 0x0025_63EB;
const COL_BADGE_OK: u32 = 0x0016_A34A;
const COL_BADGE_BOOTING: u32 = 0x00D9_7706;
const COL_NET_BG: u32 = 0x0011_1B2E;

const TERM_COLS: usize = 52;
const TERM_ROWS: usize = 17;
const NET_COLS: usize = 38;
const NET_ROWS: usize = 12;

const BTN_LABEL_SYSINFO: &str = "SysInfo";
const BTN_LABEL_NETINFO: &str = "Net Info";
const BTN_LABEL_FETCH: &str = "Fetch Web";
const BTN_LABEL_DNS: &str = "DNS";
const BTN_LABEL_SHADER: &str = "3D Shader";
const BTN_LABEL_CLEAR: &str = "Clear";

const CMD_SYSINFO: &[u8] = b"sysinfo\n";
const CMD_NETINFO: &[u8] = b"netinfo\n";
const CMD_FETCH_EXAMPLE: &[u8] = b"fetch https://example.com\n";
const CMD_DNS_EXAMPLE: &[u8] = b"dns example.com\n";

const BADGE_TEXT_LIVE: &str = "pKVM LIVE";
const BADGE_TEXT_BOOTING: &str = "BOOTING..";
const WIN_TITLE_TERMINAL: &str = "HR-OS Terminal (HR> )";
const WIN_TITLE_TELEMETRY: &str = "pKVM / AVF Microkernel";
const WIN_TITLE_NETWORK: &str = "Wi-Fi Network Bridge";
const WIN_TITLE_COMMANDS: &str = "HR-OS Desktop & Network Commands";

const TERM_ACCENT_PREFIX_HROS: &[u8] = b"[HROS";
const TERM_ACCENT_PREFIX_PROMPT: &[u8] = b"HR>";

const SUBTITLE_ARCH: &str = "Android AVF ARM64 EL1/EL0t";
const SUBTITLE_SECURITY: &str = "W^X + FEAT_PAN + Cap IPC";
const KV_VSOCK_CID: &str = "Vsock CID: ";
const KV_PROCS: &str = "Procs:     ";
const KV_HEAP_KIB: &str = "Heap KiB:  ";
const KV_RX_BYTES: &str = "RX Bytes:  ";
const KV_TX_BYTES: &str = "TX Bytes:  ";
const KV_FRAMES: &str = "Frames:    ";
const KV_UPTIME_S: &str = "Uptime s:  ";
const NET_HINT_DEFAULT: &str = "Tap 'Fetch Web' or 'Net Info'";

const HELP_LINE_NETINFO: &str = "netinfo             Show Android AVF wlan0 IP";
const HELP_LINE_FETCH: &str = "fetch <url>         Live HTTP/HTTPS GET";
const HELP_LINE_DNS: &str = "dns <host>          Resolve DNS over Wi-Fi";
const HELP_LINE_PING: &str = "ping <host:port>    Measure TCP RTT (ms)";
const HELP_LINE_SYSINFO: &str = "sysinfo / ps / help Microkernel commands";

const START_MENU_ITEMS: [&str; 4] = [
    "System Info",
    "Network Status",
    "Fetch example.com",
    "Cycle 3D Shader",
];

const TASKBAR_START_LABEL: &str = "Start";
const TASKBAR_BRAND_LABEL: &str = "HR-OS v0.1 | pKVM / AVF";
const TASKBAR_UPTIME_PREFIX: &str = "UP ";

/// Clickable desktop toolbar actions triggered by Android AVF touch/pointer input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopAction {
    None,
    StartToggle,
    RunSysInfo,
    RunNetInfo,
    FetchWeb,
    RunDnsLookup,
    Cycle3dShader,
    ClearTerminal,
}

impl DesktopAction {
    #[inline]
    pub const fn shell_command(self) -> Option<&'static [u8]> {
        match self {
            Self::RunSysInfo => Some(CMD_SYSINFO),
            Self::RunNetInfo => Some(CMD_NETINFO),
            Self::FetchWeb => Some(CMD_FETCH_EXAMPLE),
            Self::RunDnsLookup => Some(CMD_DNS_EXAMPLE),
            Self::None | Self::StartToggle | Self::Cycle3dShader | Self::ClearTerminal => None,
        }
    }
}

#[derive(Clone, Copy)]
struct ButtonRect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    label: &'static str,
    action: DesktopAction,
}

const TOOLBAR_BUTTONS: [ButtonRect; 6] = [
    ButtonRect {
        x: 20,
        y: 18,
        w: 98,
        h: 28,
        label: BTN_LABEL_SYSINFO,
        action: DesktopAction::RunSysInfo,
    },
    ButtonRect {
        x: 126,
        y: 18,
        w: 98,
        h: 28,
        label: BTN_LABEL_NETINFO,
        action: DesktopAction::RunNetInfo,
    },
    ButtonRect {
        x: 232,
        y: 18,
        w: 112,
        h: 28,
        label: BTN_LABEL_FETCH,
        action: DesktopAction::FetchWeb,
    },
    ButtonRect {
        x: 352,
        y: 18,
        w: 88,
        h: 28,
        label: BTN_LABEL_DNS,
        action: DesktopAction::RunDnsLookup,
    },
    ButtonRect {
        x: 448,
        y: 18,
        w: 112,
        h: 28,
        label: BTN_LABEL_SHADER,
        action: DesktopAction::Cycle3dShader,
    },
    ButtonRect {
        x: 568,
        y: 18,
        w: 88,
        h: 28,
        label: BTN_LABEL_CLEAR,
        action: DesktopAction::ClearTerminal,
    },
];

/// Snapshot of runtime microkernel/vsock metrics displayed in the desktop UI.
#[derive(Clone, Copy, Default)]
pub struct DesktopMetrics {
    pub guest_cid: u64,
    pub ticks: u64,
    pub heap_used: u64,
    pub heap_total: u64,
    pub proc_count: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub frames_sent: u64,
    pub connected: bool,
}

struct DesktopState {
    cursor_x: usize,
    cursor_y: usize,
    start_open: bool,
    shader_phase: u32,
    dirty: bool,
    term_lines: [[u8; TERM_COLS]; TERM_ROWS],
    term_lens: [usize; TERM_ROWS],
    term_cur_row: usize,
    net_status: [u8; 64],
    net_status_len: usize,
    net_lines: [[u8; NET_COLS]; NET_ROWS],
    net_lens: [usize; NET_ROWS],
}

impl DesktopState {
    const fn new() -> Self {
        Self {
            cursor_x: DESKTOP_W / 2,
            cursor_y: DESKTOP_H / 2,
            start_open: false,
            shader_phase: 0,
            dirty: true,
            term_lines: [[b' '; TERM_COLS]; TERM_ROWS],
            term_lens: [0; TERM_ROWS],
            term_cur_row: 0,
            net_status: [b' '; 64],
            net_status_len: 0,
            net_lines: [[b' '; NET_COLS]; NET_ROWS],
            net_lens: [0; NET_ROWS],
        }
    }

    fn push_term_byte(&mut self, b: u8) {
        if b == b'\r' {
            return;
        }
        if b == b'\n' {
            self.advance_term_row();
            self.dirty = true;
            return;
        }
        if b == 8 || b == 127 {
            let r = self.term_cur_row;
            if self.term_lens[r] > 0 {
                self.term_lens[r] -= 1;
                self.term_lines[r][self.term_lens[r]] = b' ';
                self.dirty = true;
            }
            return;
        }
        if (0x20..0x7F).contains(&b) {
            let r = self.term_cur_row;
            if self.term_lens[r] >= TERM_COLS {
                self.advance_term_row();
            }
            let rr = self.term_cur_row;
            let col = self.term_lens[rr];
            self.term_lines[rr][col] = b;
            self.term_lens[rr] = col + 1;
            self.dirty = true;
        }
    }

    fn advance_term_row(&mut self) {
        if self.term_cur_row + 1 < TERM_ROWS {
            self.term_cur_row += 1;
        } else {
            for r in 1..TERM_ROWS {
                self.term_lines[r - 1] = self.term_lines[r];
                self.term_lens[r - 1] = self.term_lens[r];
            }
            self.term_lines[TERM_ROWS - 1] = [b' '; TERM_COLS];
            self.term_lens[TERM_ROWS - 1] = 0;
        }
    }

    fn clear_term(&mut self) {
        self.term_lines = [[b' '; TERM_COLS]; TERM_ROWS];
        self.term_lens = [0; TERM_ROWS];
        self.term_cur_row = 0;
        self.dirty = true;
    }

    fn set_net_output(&mut self, status: &str, body: &[u8]) {
        let sbytes = status.as_bytes();
        let slen = sbytes.len().min(self.net_status.len());
        self.net_status[..slen].copy_from_slice(&sbytes[..slen]);
        self.net_status_len = slen;

        self.net_lines = [[b' '; NET_COLS]; NET_ROWS];
        self.net_lens = [0; NET_ROWS];
        let mut row = 0usize;
        let mut col = 0usize;
        for &b in body {
            if row >= NET_ROWS {
                break;
            }
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                self.net_lens[row] = col;
                row += 1;
                col = 0;
                continue;
            }
            let ch = if (0x20..0x7F).contains(&b) { b } else { b' ' };
            self.net_lines[row][col] = ch;
            col += 1;
            if col >= NET_COLS {
                self.net_lens[row] = col;
                row += 1;
                col = 0;
            }
        }
        if row < NET_ROWS {
            self.net_lens[row] = col;
        }
        self.dirty = true;
    }
}

static DESKTOP_LOCK: AtomicBool = AtomicBool::new(false);
static mut DESKTOP: DesktopState = DesktopState::new();

#[inline]
fn with_desktop<R>(f: impl FnOnce(&mut DesktopState) -> R) -> R {
    while DESKTOP_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        != Ok(false)
    {
        core::hint::spin_loop();
    }
    // SAFETY: Serialized exclusively by `DESKTOP_LOCK`.
    let out = f(unsafe { crate::static_mut(&raw mut DESKTOP) });
    DESKTOP_LOCK.store(false, Ordering::Release);
    out
}

pub fn push_terminal_byte(b: u8) {
    with_desktop(|d| d.push_term_byte(b));
}

pub fn set_network_card(status: &str, body: &[u8]) {
    with_desktop(|d| d.set_net_output(status, body));
}

pub fn move_cursor(x: usize, y: usize) {
    with_desktop(|d| {
        d.cursor_x = x.min(DESKTOP_W - 1);
        d.cursor_y = y.min(DESKTOP_H - 1);
        d.dirty = true;
    });
}

pub fn mark_dirty() {
    with_desktop(|d| d.dirty = true);
}

pub fn is_dirty() -> bool {
    with_desktop(|d| d.dirty)
}

pub fn handle_tap(x: usize, y: usize) -> DesktopAction {
    let cx = x.min(DESKTOP_W - 1);
    let cy = y.min(DESKTOP_H - 1);
    with_desktop(|d| {
        d.cursor_x = cx;
        d.cursor_y = cy;
        d.dirty = true;
        if cy >= DESKTOP_H - TASKBAR_H && cx < 104 {
            d.start_open = !d.start_open;
            return DesktopAction::StartToggle;
        }
        if d.start_open
            && (8..210).contains(&cx)
            && (DESKTOP_H - TASKBAR_H - 140..DESKTOP_H - TASKBAR_H).contains(&cy)
        {
            let rel = cy - (DESKTOP_H - TASKBAR_H - 140);
            d.start_open = false;
            return match rel / 35 {
                0 => DesktopAction::RunSysInfo,
                1 => DesktopAction::RunNetInfo,
                2 => DesktopAction::FetchWeb,
                _ => {
                    d.shader_phase = d.shader_phase.wrapping_add(1);
                    DesktopAction::Cycle3dShader
                }
            };
        }
        d.start_open = false;
        for btn in &TOOLBAR_BUTTONS {
            if cx >= btn.x && cx < btn.x + btn.w && cy >= btn.y && cy < btn.y + btn.h {
                match btn.action {
                    DesktopAction::ClearTerminal => d.clear_term(),
                    DesktopAction::Cycle3dShader => {
                        d.shader_phase = d.shader_phase.wrapping_add(1);
                    }
                    _ => {}
                }
                return btn.action;
            }
        }
        DesktopAction::None
    })
}

fn fill_rect(fb: &mut [u32], x: usize, y: usize, w: usize, h: usize, color: u32) {
    let x1 = x.saturating_add(w).min(DESKTOP_W);
    let y1 = y.saturating_add(h).min(DESKTOP_H);
    for row in y..y1 {
        let base = row * DESKTOP_W;
        for col in x..x1 {
            fb[base + col] = color;
        }
    }
}

fn stroke_rect(fb: &mut [u32], x: usize, y: usize, w: usize, h: usize, color: u32) {
    if w == 0 || h == 0 {
        return;
    }
    fill_rect(fb, x, y, w, 1, color);
    fill_rect(fb, x, y + h - 1, w, 1, color);
    fill_rect(fb, x, y, 1, h, color);
    fill_rect(fb, x + w - 1, y, 1, h, color);
}

fn draw_char(fb: &mut [u32], x: usize, y: usize, ch: u8, color: u32) {
    if x + 8 > DESKTOP_W || y + 16 > DESKTOP_H {
        return;
    }
    let idx = if (32..=126).contains(&ch) {
        (ch - 32) as usize
    } else {
        0
    };
    let glyph = &FONT_8X16[idx * 16..(idx + 1) * 16];
    for (row, &bits) in glyph.iter().enumerate() {
        let base = (y + row) * DESKTOP_W + x;
        for col in 0..8usize {
            if (bits & (0x80 >> col)) != 0 {
                fb[base + col] = color;
            }
        }
    }
}

fn draw_bytes(fb: &mut [u32], mut x: usize, y: usize, bytes: &[u8], color: u32) {
    for &b in bytes {
        if x + 8 > DESKTOP_W {
            break;
        }
        draw_char(fb, x, y, b, color);
        x += 8;
    }
}

fn draw_str(fb: &mut [u32], x: usize, y: usize, s: &str, color: u32) {
    draw_bytes(fb, x, y, s.as_bytes(), color);
}

fn fmt_u64(mut val: u64, buf: &mut [u8; 24]) -> &[u8] {
    let mut pos = buf.len();
    if val == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while val > 0 {
            pos -= 1;
            buf[pos] = b'0' + (val % 10) as u8;
            val /= 10;
        }
    }
    &buf[pos..]
}

fn draw_kv_u64(fb: &mut [u32], x: usize, y: usize, label: &str, val: u64, val_col: u32) {
    draw_str(fb, x, y, label, COL_TEXT_MUTED);
    let mut buf = [0u8; 24];
    draw_bytes(fb, x + label.len() * 8, y, fmt_u64(val, &mut buf), val_col);
}

fn draw_window(fb: &mut [u32], x: usize, y: usize, w: usize, h: usize, title: &str, bar_col: u32) {
    fill_rect(fb, x + 3, y + 3, w, h, 0x0012_2B4C);
    fill_rect(fb, x, y, w, h, COL_WIN_BG);
    fill_rect(fb, x, y, w, 24, bar_col);
    stroke_rect(fb, x, y, w, h, COL_WIN_BORDER);
    draw_str(fb, x + 8, y + 4, title, COL_WHITE);
    fill_rect(fb, x + w - 20, y + 5, 14, 14, 0x00DC_2626);
    draw_char(fb, x + w - 17, y + 4, b'x', COL_WHITE);
}

fn draw_gouraud_triangle_card(fb: &mut [u32], bx: usize, by: usize, size: usize, phase: u32) {
    fill_rect(fb, bx, by, size, size, 0x000D_1429);
    stroke_rect(fb, bx, by, size, size, COL_WHITE);
    let s = size as i32;
    let ax = s / 2;
    let ay = 8;
    // Counter-clockwise screen-space ordering so `denom > 0` for interior barycentric weights.
    let vbx = s - 8;
    let vby = s - 8;
    let vcx = 8;
    let vcy = s - 8;
    let denom = ((vby - vcy) * (ax - vcx) + (vcx - vbx) * (ay - vcy)).max(1);

    let mut py = 1;
    while py < s - 1 {
        let mut px = 1;
        while px < s - 1 {
            let w0 = (vby - vcy) * (px - vcx) + (vcx - vbx) * (py - vcy);
            let w1 = (vcy - ay) * (px - vcx) + (ax - vcx) * (py - vcy);
            let w2 = denom - w0 - w1;
            if w0 >= 0 && w1 >= 0 && w2 >= 0 {
                let c0 = (((w0 * 255) / denom) as u32) & 0xF8;
                let c1 = (((w1 * 255) / denom) as u32) & 0xF8;
                let c2 = (((w2 * 255) / denom) as u32) & 0xF8;
                let (r, g, b) = match phase % 3 {
                    0 => (c1, c2, c0),
                    1 => (c0, c1, c2),
                    _ => (c2, c0, c1),
                };
                let col = (r << 16) | (g << 8) | b;
                let bw = 2usize.min((s - 1 - px) as usize);
                let bh = 2usize.min((s - 1 - py) as usize);
                fill_rect(fb, bx + px as usize, by + py as usize, bw, bh, col);
            }
            px += 2;
        }
        py += 2;
    }
}

fn draw_cursor(fb: &mut [u32], cx: usize, cy: usize) {
    const ARROW: [u8; 12] = [
        0b1000_0000,
        0b1100_0000,
        0b1110_0000,
        0b1111_0000,
        0b1111_1000,
        0b1111_1100,
        0b1111_1110,
        0b1111_0000,
        0b1101_1000,
        0b1001_1000,
        0b0000_1100,
        0b0000_1100,
    ];
    for (dy, &mask) in ARROW.iter().enumerate() {
        let py = cy + dy;
        if py >= DESKTOP_H {
            break;
        }
        for dx in 0..8usize {
            let px = cx + dx;
            if px >= DESKTOP_W {
                break;
            }
            if (mask & (0x80 >> dx)) != 0 {
                fb[py * DESKTOP_W + px] = if dx == 0 || dy == 0 { 0 } else { COL_WHITE };
            }
        }
    }
}

/// Renders the full HR-OS Cobalt Desktop into `fb` (`800x600` `u32` `0x00RRGGBB`) and clears `dirty`.
pub fn render_desktop(fb: &mut [u32], metrics: DesktopMetrics) {
    if fb.len() < DESKTOP_W * DESKTOP_H {
        return;
    }
    let sky_h = DESKTOP_H - TASKBAR_H;
    // Vertical gradient in 12px bands so RLE32 compresses the background to < 1 KiB.
    const BAND: usize = 12;
    let mut y = 0usize;
    while y < sky_h {
        let bh = BAND.min(sky_h - y);
        let t = (y * 255) / sky_h.max(1);
        let r = (((COL_SKY_TOP >> 16) & 0xFF) * (255 - t as u32)
            + ((COL_SKY_BOT >> 16) & 0xFF) * (t as u32))
            / 255;
        let g = (((COL_SKY_TOP >> 8) & 0xFF) * (255 - t as u32)
            + ((COL_SKY_BOT >> 8) & 0xFF) * (t as u32))
            / 255;
        let b = ((COL_SKY_TOP & 0xFF) * (255 - t as u32) + (COL_SKY_BOT & 0xFF) * (t as u32)) / 255;
        fill_rect(fb, 0, y, DESKTOP_W, bh, (r << 16) | (g << 8) | b);
        y += bh;
    }

    // Quick-action toolbar
    for btn in &TOOLBAR_BUTTONS {
        fill_rect(fb, btn.x, btn.y, btn.w, btn.h, COL_BTN_BG);
        stroke_rect(fb, btn.x, btn.y, btn.w, btn.h, COL_WIN_BORDER);
        let tx = btn.x + (btn.w.saturating_sub(btn.label.len() * 8)) / 2;
        draw_str(fb, tx, btn.y + 6, btn.label, COL_TEXT_DARK);
    }
    // Live link status pill
    let (pill_col, badge_text) = if metrics.connected {
        (COL_BADGE_OK, BADGE_TEXT_LIVE)
    } else {
        (COL_BADGE_BOOTING, BADGE_TEXT_BOOTING)
    };
    fill_rect(fb, 672, 18, 108, 28, pill_col);
    draw_str(fb, 682, 24, badge_text, COL_WHITE);

    with_desktop(|d| {
        // Window 1: Live Interactive Terminal (left)
        draw_window(fb, 20, 62, 434, 326, WIN_TITLE_TERMINAL, COL_TITLE_ACTIVE);
        fill_rect(fb, 26, 92, 422, 290, COL_TERM_BG);
        for row in 0..TERM_ROWS {
            let len = d.term_lens[row];
            if len > 0 {
                let col = if d.term_lines[row].starts_with(TERM_ACCENT_PREFIX_HROS)
                    || d.term_lines[row].starts_with(TERM_ACCENT_PREFIX_PROMPT)
                {
                    COL_TERM_ACCENT
                } else {
                    COL_TERM_FG
                };
                draw_bytes(fb, 32, 98 + row * 16, &d.term_lines[row][..len], col);
            }
        }

        // Window 2: pKVM / AVF Microkernel Telemetry + Shader Widget (top right)
        draw_window(fb, 468, 62, 312, 224, WIN_TITLE_TELEMETRY, COL_TITLE_SECOND);
        draw_str(fb, 480, 94, SUBTITLE_ARCH, COL_TEXT_DARK);
        draw_str(fb, 480, 114, SUBTITLE_SECURITY, COL_BADGE_OK);
        draw_kv_u64(fb, 480, 138, KV_VSOCK_CID, metrics.guest_cid, COL_TEXT_DARK);
        draw_kv_u64(
            fb,
            480,
            158,
            KV_PROCS,
            u64::from(metrics.proc_count),
            COL_TEXT_DARK,
        );
        draw_kv_u64(
            fb,
            480,
            178,
            KV_HEAP_KIB,
            metrics.heap_used / 1024,
            COL_TEXT_DARK,
        );
        draw_kv_u64(fb, 480, 198, KV_RX_BYTES, metrics.rx_bytes, COL_TEXT_DARK);
        draw_kv_u64(fb, 480, 218, KV_TX_BYTES, metrics.tx_bytes, COL_TEXT_DARK);
        draw_kv_u64(fb, 480, 238, KV_FRAMES, metrics.frames_sent, COL_TEXT_DARK);
        draw_kv_u64(
            fb,
            480,
            258,
            KV_UPTIME_S,
            metrics.ticks / 1000,
            COL_TEXT_DARK,
        );
        draw_gouraud_triangle_card(fb, 680, 132, 86, d.shader_phase);

        // Window 3: Live Network & Web Fetch (bottom right)
        draw_window(fb, 468, 298, 312, 252, WIN_TITLE_NETWORK, COL_TITLE_SECOND);
        fill_rect(fb, 474, 326, 300, 22, COL_BTN_ACTIVE);
        if d.net_status_len > 0 {
            draw_bytes(
                fb,
                480,
                329,
                &d.net_status[..d.net_status_len.min(36)],
                COL_WHITE,
            );
        } else {
            draw_str(fb, 480, 329, NET_HINT_DEFAULT, COL_WHITE);
        }
        fill_rect(fb, 474, 352, 300, 192, COL_NET_BG);
        for row in 0..NET_ROWS {
            let len = d.net_lens[row];
            if len > 0 {
                draw_bytes(fb, 478, 354 + row * 15, &d.net_lines[row][..len], COL_WHITE);
            }
        }

        // Bottom info card below terminal
        draw_window(fb, 20, 400, 434, 150, WIN_TITLE_COMMANDS, COL_TITLE_SECOND);
        draw_str(fb, 32, 434, HELP_LINE_NETINFO, COL_TEXT_DARK);
        draw_str(fb, 32, 454, HELP_LINE_FETCH, COL_TEXT_DARK);
        draw_str(fb, 32, 474, HELP_LINE_DNS, COL_TEXT_DARK);
        draw_str(fb, 32, 494, HELP_LINE_PING, COL_TEXT_DARK);
        draw_str(fb, 32, 514, HELP_LINE_SYSINFO, COL_TEXT_MUTED);

        // Start menu popup
        if d.start_open {
            let sy = DESKTOP_H - TASKBAR_H - 140;
            fill_rect(fb, 8, sy, 202, 140, COL_WIN_BG);
            stroke_rect(fb, 8, sy, 202, 140, COL_WIN_BORDER);
            for (idx, item) in START_MENU_ITEMS.iter().enumerate() {
                let iy = sy + idx * 35;
                if idx % 2 == 1 {
                    fill_rect(fb, 10, iy, 198, 34, COL_BTN_BG);
                }
                draw_str(fb, 20, iy + 9, item, COL_TEXT_DARK);
            }
        }

        // Taskbar
        fill_rect(fb, 0, sky_h, DESKTOP_W, TASKBAR_H, COL_TASKBAR);
        fill_rect(fb, 0, sky_h, 104, TASKBAR_H, COL_START);
        draw_str(fb, 24, sky_h + 9, TASKBAR_START_LABEL, COL_WHITE);
        draw_str(fb, 120, sky_h + 9, TASKBAR_BRAND_LABEL, COL_WHITE);
        let mut tbuf = [0u8; 24];
        let secs = fmt_u64(metrics.ticks / 1000, &mut tbuf);
        draw_str(fb, 680, sky_h + 9, TASKBAR_UPTIME_PREFIX, COL_TERM_ACCENT);
        draw_bytes(fb, 704, sky_h + 9, secs, COL_WHITE);
        draw_char(fb, 704 + secs.len() * 8, sky_h + 9, b's', COL_WHITE);

        draw_cursor(fb, d.cursor_x, d.cursor_y);
        d.dirty = false;
    });
}
