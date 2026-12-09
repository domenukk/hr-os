//! HID event queues and ASCII-to-PS/2 Set-1 scancode translator for `EL0t` Servo desktop input
//! over Android AVF `virtio-vsock`.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use libhr_common::syscall::{
    PINCH_ZOOM_SCALE_MAX_MILLI, PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_NEUTRAL_MILLI,
};

const MIN_SYNCED_EPOCH_MS: u64 = 1_700_000_000_000;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const CLOCK_SYNC_EXTRA_BYTES: usize = 20;
static SYNCED_EPOCH_MS: AtomicU64 = AtomicU64::new(0);
static SYNCED_MONO_NS: AtomicU64 = AtomicU64::new(0);
static SYNCED_TZ_OFFSET_MIN: AtomicI32 = AtomicI32::new(0);
static SYNCED_MEMORY_MIB: AtomicU32 = AtomicU32::new(0);
static SYNCED_NUM_CPUS: AtomicU32 = AtomicU32::new(0);

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn apply_clock_sync(extra: &[u8], mono_ns: u64) -> bool {
    if extra.len() < CLOCK_SYNC_EXTRA_BYTES {
        return false;
    }
    let epoch_ms = u64::from_le_bytes([
        extra[0], extra[1], extra[2], extra[3], extra[4], extra[5], extra[6], extra[7],
    ]);
    let tz_min = i32::from_le_bytes([extra[8], extra[9], extra[10], extra[11]]);
    let mem_mib = u32::from_le_bytes([extra[12], extra[13], extra[14], extra[15]]);
    let num_cpus = u32::from_le_bytes([extra[16], extra[17], extra[18], extra[19]]);
    if epoch_ms >= MIN_SYNCED_EPOCH_MS {
        SYNCED_MONO_NS.store(mono_ns, Ordering::Release);
        SYNCED_EPOCH_MS.store(epoch_ms, Ordering::Release);
    }
    if (-840..=840).contains(&tz_min) {
        SYNCED_TZ_OFFSET_MIN.store(tz_min, Ordering::Release);
    }
    if mem_mib > 0 {
        SYNCED_MEMORY_MIB.store(mem_mib, Ordering::Release);
    }
    if num_cpus > 0 {
        SYNCED_NUM_CPUS.store(num_cpus.min(64), Ordering::Release);
    }
    epoch_ms >= MIN_SYNCED_EPOCH_MS
}

pub(crate) fn realtime_clock_ns(now_mono_ns: u64) -> Option<u64> {
    let base_ms = SYNCED_EPOCH_MS.load(Ordering::Acquire);
    if base_ms < MIN_SYNCED_EPOCH_MS {
        return None;
    }
    let base_mono = SYNCED_MONO_NS.load(Ordering::Acquire);
    let delta_ns = now_mono_ns.saturating_sub(base_mono);
    base_ms.checked_mul(1_000_000)?.checked_add(delta_ns)
}

pub(crate) fn host_sync_snapshot() -> (i32, u32, u32) {
    (
        SYNCED_TZ_OFFSET_MIN.load(Ordering::Acquire),
        SYNCED_MEMORY_MIB.load(Ordering::Acquire),
        SYNCED_NUM_CPUS.load(Ordering::Acquire),
    )
}

const NS_PER_SEC_U64: u64 = 1_000_000_000;
const CLOCK_REALTIME_ID: i64 = 0;
const CLOCK_REALTIME_COARSE_ID: i64 = 5;

pub(crate) unsafe fn handle_ring3_clock_gettime(clk_id: i64, user_ts: usize, mono_ns: u64) -> i64 {
    let ns = if clk_id == CLOCK_REALTIME_ID || clk_id == CLOCK_REALTIME_COARSE_ID {
        match realtime_clock_ns(mono_ns) {
            Some(synced) => synced,
            None => mono_ns,
        }
    } else {
        mono_ns
    };
    let ts: [i64; 2] = [(ns / NS_PER_SEC_U64) as i64, (ns % NS_PER_SEC_U64) as i64];
    let rc = crate::paging::hr_copy_to_user(
        user_ts as i64,
        ts.as_ptr().cast::<u8>() as i64,
        core::mem::size_of::<[i64; 2]>() as i64,
    );
    if rc < 0 {
        -14
    } else {
        0
    }
}

pub(crate) unsafe fn handle_ring3_gettimeofday(
    user_tv: usize,
    user_tz: usize,
    mono_ns: u64,
) -> i64 {
    if user_tv != 0 {
        let ns = match realtime_clock_ns(mono_ns) {
            Some(synced) => synced,
            None => mono_ns,
        };
        let tv: [i64; 2] = [
            (ns / NS_PER_SEC_U64) as i64,
            ((ns % NS_PER_SEC_U64) / 1000) as i64,
        ];
        if crate::paging::hr_copy_to_user(
            user_tv as i64,
            tv.as_ptr().cast::<u8>() as i64,
            core::mem::size_of::<[i64; 2]>() as i64,
        ) < 0
        {
            return -14;
        }
    }
    if user_tz != 0 {
        let (tz_min, _, _) = host_sync_snapshot();
        let tz: [i32; 2] = [-tz_min, 0];
        if crate::paging::hr_copy_to_user(
            user_tz as i64,
            tz.as_ptr().cast::<u8>() as i64,
            core::mem::size_of::<[i32; 2]>() as i64,
        ) < 0
        {
            return -14;
        }
    }
    0
}

#[repr(C)]
struct LinuxSysinfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    pad2: u32,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
    _f: [u8; 4],
}

pub(crate) unsafe fn handle_ring3_sysinfo(user_info: usize, mono_ns: u64) -> i64 {
    let (_, mem_mib, num_cpus) = host_sync_snapshot();
    let total_bytes = if mem_mib > 0 {
        u64::from(mem_mib) << 20
    } else {
        512u64 << 20
    };
    let info = LinuxSysinfo {
        uptime: (mono_ns / NS_PER_SEC_U64) as i64,
        loads: [0; 3],
        totalram: total_bytes,
        freeram: total_bytes / 2,
        sharedram: 0,
        bufferram: 0,
        totalswap: 0,
        freeswap: 0,
        procs: if num_cpus > 0 { num_cpus as u16 } else { 1 },
        pad: 0,
        pad2: 0,
        totalhigh: 0,
        freehigh: 0,
        mem_unit: 1,
        _f: [0; 4],
    };
    let rc = crate::paging::hr_copy_to_user(
        user_info as i64,
        (&raw const info).cast::<u8>() as i64,
        core::mem::size_of::<LinuxSysinfo>() as i64,
    );
    if rc < 0 {
        -14
    } else {
        0
    }
}

const KB_CAP: usize = 512;
const CHAR_CAP: usize = 2048;
const MOUSE_CAP: usize = 256;
const SC_LSHIFT_MAKE: u8 = 0x2A;
const SC_LSHIFT_BREAK: u8 = 0xAA;
const SC_BACKSPACE_MAKE: u8 = 0x0E;
const SC_TAB_MAKE: u8 = 0x0F;
const SC_ENTER_MAKE: u8 = 0x1C;
const SC_ESC_MAKE: u8 = 0x01;

static SERVO_DESKTOP_ACTIVE: AtomicBool = AtomicBool::new(false);
static HID_LOCK: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
struct MouseEv {
    x: i64,
    y: i64,
    buttons: i64,
}

struct HidQueues {
    kb_buf: [u8; KB_CAP],
    kb_head: usize,
    kb_tail: usize,
    kb_len: usize,
    char_buf: [u8; CHAR_CAP],
    char_head: usize,
    char_tail: usize,
    char_len: usize,
    mouse_buf: [MouseEv; MOUSE_CAP],
    mouse_head: usize,
    mouse_tail: usize,
    mouse_len: usize,
    cur_x: i64,
    cur_y: i64,
    cur_btns: i64,
    wheel_dx: i32,
    wheel_dy: i32,
    has_wheel: bool,
    pinch_scale_milli: i32,
    pinch_cx: i64,
    pinch_cy: i64,
    has_pinch: bool,
    pending_resize: Option<(u16, u16)>,
}

impl HidQueues {
    const fn new() -> Self {
        Self {
            kb_buf: [0; KB_CAP],
            kb_head: 0,
            kb_tail: 0,
            kb_len: 0,
            char_buf: [0; CHAR_CAP],
            char_head: 0,
            char_tail: 0,
            char_len: 0,
            mouse_buf: [MouseEv {
                x: 400,
                y: 300,
                buttons: 0,
            }; MOUSE_CAP],
            mouse_head: 0,
            mouse_tail: 0,
            mouse_len: 0,
            cur_x: 400,
            cur_y: 300,
            cur_btns: 0,
            wheel_dx: 0,
            wheel_dy: 0,
            has_wheel: false,
            pinch_scale_milli: PINCH_ZOOM_SCALE_NEUTRAL_MILLI,
            pinch_cx: 0,
            pinch_cy: 0,
            has_pinch: false,
            pending_resize: None,
        }
    }

    fn push_ch(&mut self, ch: u8) {
        if self.char_len >= CHAR_CAP {
            return;
        }
        self.char_buf[self.char_tail] = ch;
        self.char_tail = (self.char_tail + 1) % CHAR_CAP;
        self.char_len += 1;
    }

    fn pop_ch(&mut self) -> Option<u8> {
        if self.char_len == 0 {
            return None;
        }
        let ch = self.char_buf[self.char_head];
        self.char_head = (self.char_head + 1) % CHAR_CAP;
        self.char_len -= 1;
        Some(ch)
    }

    fn push_sc(&mut self, sc: u8) {
        if self.kb_len >= KB_CAP {
            return;
        }
        self.kb_buf[self.kb_tail] = sc;
        self.kb_tail = (self.kb_tail + 1) % KB_CAP;
        self.kb_len += 1;
    }

    fn pop_sc(&mut self) -> Option<u8> {
        if self.kb_len == 0 {
            return None;
        }
        let sc = self.kb_buf[self.kb_head];
        self.kb_head = (self.kb_head + 1) % KB_CAP;
        self.kb_len -= 1;
        Some(sc)
    }

    fn push_mouse(&mut self, x: i64, y: i64, buttons: i64) {
        // Coalesce consecutive pure pointer-move events without ever overwriting a button transition.
        if self.mouse_len > 0 {
            let last_idx = (self.mouse_tail + MOUSE_CAP - 1) % MOUSE_CAP;
            let prev_btns = if self.mouse_len >= 2 {
                let prev_idx = (self.mouse_tail + MOUSE_CAP - 2) % MOUSE_CAP;
                self.mouse_buf[prev_idx].buttons
            } else {
                self.cur_btns
            };
            if self.mouse_buf[last_idx].buttons == buttons && prev_btns == buttons {
                self.mouse_buf[last_idx].x = x;
                self.mouse_buf[last_idx].y = y;
                return;
            }
        }
        if self.mouse_len >= MOUSE_CAP {
            self.mouse_head = (self.mouse_head + 1) % MOUSE_CAP;
            self.mouse_len -= 1;
        }
        self.mouse_buf[self.mouse_tail] = MouseEv { x, y, buttons };
        self.mouse_tail = (self.mouse_tail + 1) % MOUSE_CAP;
        self.mouse_len += 1;
    }

    fn peek_sync_mouse(&mut self) -> bool {
        if self.mouse_len == 0 {
            return false;
        }
        let front = self.mouse_buf[self.mouse_head];
        self.cur_x = front.x;
        self.cur_y = front.y;
        true
    }

    fn pop_mouse(&mut self) -> Option<MouseEv> {
        if self.mouse_len == 0 {
            return None;
        }
        let ev = self.mouse_buf[self.mouse_head];
        self.mouse_head = (self.mouse_head + 1) % MOUSE_CAP;
        self.mouse_len -= 1;
        self.cur_x = ev.x;
        self.cur_y = ev.y;
        self.cur_btns = ev.buttons;
        Some(ev)
    }
}

static mut HID_STATE: HidQueues = HidQueues::new();

#[inline]
fn with_hid<R>(f: impl FnOnce(&mut HidQueues) -> R) -> R {
    while HID_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        != Ok(false)
    {
        core::hint::spin_loop();
    }
    // SAFETY: Protected exclusively by `HID_LOCK`.
    let out = f(unsafe { crate::static_mut(&raw mut HID_STATE) });
    HID_LOCK.store(false, Ordering::Release);
    out
}

#[inline]
pub fn set_servo_desktop_active(active: bool) {
    SERVO_DESKTOP_ACTIVE.store(active, Ordering::Release);
}

#[inline]
pub fn is_servo_desktop_active() -> bool {
    SERVO_DESKTOP_ACTIVE.load(Ordering::Acquire)
}

/// Maps an ASCII byte to `(set1_make_code, needs_shift)` matching `US_QWERTY_UNSHIFTED`/`SHIFTED`.
pub(crate) fn ascii_to_set1_scancode(ch: u8) -> Option<(u8, bool)> {
    const UNSHIFTED: [u8; 58] = [
        0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 8, b'\t',
        b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', b'\n', 0, b'a',
        b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\', b'z', b'x',
        b'c', b'v', b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
    ];
    const SHIFTED: [u8; 58] = [
        0, 27, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', 8, b'\t',
        b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', b'\n', 0, b'A',
        b'S', b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|', b'Z', b'X',
        b'C', b'V', b'B', b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
    ];
    let norm = match ch {
        b'\r' => b'\n',
        127 => 8,
        other => other,
    };
    if norm == 0 {
        return None;
    }
    for (sc, &u) in UNSHIFTED.iter().enumerate() {
        if u != 0 && u == norm {
            return Some((sc as u8, false));
        }
    }
    for (sc, &s) in SHIFTED.iter().enumerate() {
        if s != 0 && s == norm {
            return Some((sc as u8, true));
        }
    }
    None
}

pub fn push_ascii_key(ch: u8) {
    let Some((sc, shifted)) = ascii_to_set1_scancode(ch) else {
        return;
    };
    with_hid(|h| {
        if shifted {
            h.push_sc(SC_LSHIFT_MAKE);
        }
        h.push_sc(sc);
        h.push_sc(sc | 0x80);
        if shifted {
            h.push_sc(SC_LSHIFT_BREAK);
        }
    });
}

pub fn push_ascii_bytes(bytes: &[u8]) {
    for &b in bytes {
        push_ascii_key(b);
    }
}

pub fn push_raw_scancode(sc: u8) {
    with_hid(|h| h.push_sc(sc));
}

pub fn push_mouse_event(x: u16, y: u16, buttons: u16) {
    with_hid(|h| h.push_mouse(i64::from(x), i64::from(y), i64::from(buttons & 0x07)));
}

pub fn kb_has_key() -> bool {
    super::poll_and_tick_desktop();
    with_hid(|h| h.kb_len > 0)
}

pub fn kb_get_key() -> i64 {
    with_hid(|h| h.pop_sc().map_or(-1, i64::from))
}

pub fn kb_clear() {
    with_hid(|h| {
        h.kb_head = 0;
        h.kb_tail = 0;
        h.kb_len = 0;
        h.char_head = 0;
        h.char_tail = 0;
        h.char_len = 0;
    });
}

/// Pushes UTF-8 text bytes directly as character codes (printable ASCII `0x20..=0x7E` and Latin-1
/// `0xA0..=0xFF`, normalizing smart punctuation) without emitting synthetic `Shift` scancodes.
pub fn push_direct_text_utf8(bytes: &[u8]) {
    let push_tap = |h: &mut HidQueues, make: u8| {
        h.push_sc(make);
        h.push_sc(make | 0x80);
    };
    let text = match core::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_non_utf8) => {
            with_hid(|h| {
                for &b in bytes {
                    match b {
                        b'\r' | b'\n' => push_tap(h, SC_ENTER_MAKE),
                        b'\t' => push_tap(h, SC_TAB_MAKE),
                        0x08 | 0x7F => push_tap(h, SC_BACKSPACE_MAKE),
                        0x1B => push_tap(h, SC_ESC_MAKE),
                        0x20..=0x7E | 0xA0..=0xFF => h.push_ch(b),
                        _ => {}
                    }
                }
            });
            return;
        }
    };
    with_hid(|h| {
        for ch in text.chars() {
            match ch {
                '\r' | '\n' => push_tap(h, SC_ENTER_MAKE),
                '\t' => push_tap(h, SC_TAB_MAKE),
                '\u{0008}' | '\u{007F}' => push_tap(h, SC_BACKSPACE_MAKE),
                '\u{001B}' => push_tap(h, SC_ESC_MAKE),
                '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{2032}' => h.push_ch(b'\''),
                '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{2033}' => h.push_ch(b'"'),
                '\u{2010}'..='\u{2015}' | '\u{2212}' => h.push_ch(b'-'),
                '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' => h.push_ch(b' '),
                '\u{2026}' => {
                    h.push_ch(b'.');
                    h.push_ch(b'.');
                    h.push_ch(b'.');
                }
                '\u{00D7}' => h.push_ch(b'*'),
                '\u{00F7}' => h.push_ch(b'/'),
                c if (0x20..=0x7E).contains(&(c as u32)) || (0xA0..=0xFF).contains(&(c as u32)) => {
                    h.push_ch(c as u8);
                }
                _ => {}
            }
        }
    });
}

/// Pops one direct character code queued by [`push_direct_text_utf8`].
pub fn pop_direct_char() -> Option<i64> {
    with_hid(|h| h.pop_ch().map(i64::from))
}

pub fn mouse_has_event() -> bool {
    super::poll_and_tick_desktop();
    with_hid(|h| h.peek_sync_mouse())
}

pub fn mouse_x() -> i64 {
    with_hid(|h| h.cur_x)
}

pub fn mouse_y() -> i64 {
    with_hid(|h| h.cur_y)
}

pub fn mouse_buttons() -> i64 {
    with_hid(|h| h.cur_btns)
}

pub fn mouse_consume() -> i64 {
    with_hid(|h| h.pop_mouse().map_or(0, |ev| ev.buttons & 0x07))
}

/// Accumulates signed pixel wheel deltas `(dx, dy)` for smooth touch/mouse scrolling.
pub fn push_wheel_delta(dx: i16, dy: i16) {
    if dx == 0 && dy == 0 {
        return;
    }
    with_hid(|h| {
        h.wheel_dx = h.wheel_dx.saturating_add(i32::from(dx)).clamp(-4096, 4096);
        h.wheel_dy = h.wheel_dy.saturating_add(i32::from(dy)).clamp(-4096, 4096);
        h.has_wheel = h.wheel_dx != 0 || h.wheel_dy != 0;
    });
}

/// Pops accumulated `(dx, dy)` pixel wheel deltas if any are queued.
pub fn pop_wheel_delta() -> Option<(i64, i64)> {
    with_hid(|h| {
        if !h.has_wheel {
            return None;
        }
        let out = (i64::from(h.wheel_dx), i64::from(h.wheel_dy));
        h.wheel_dx = 0;
        h.wheel_dy = 0;
        h.has_wheel = false;
        Some(out)
    })
}

#[inline]
fn compose_pinch_scale_milli(prev_milli: i32, incoming_milli: i32) -> i32 {
    let denom = i64::from(PINCH_ZOOM_SCALE_NEUTRAL_MILLI);
    let half = denom / 2;
    let a = i64::from(prev_milli.clamp(PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_MAX_MILLI));
    let b = i64::from(incoming_milli.clamp(PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_MAX_MILLI));
    ((a * b + half) / denom).clamp(
        i64::from(PINCH_ZOOM_SCALE_MIN_MILLI),
        i64::from(PINCH_ZOOM_SCALE_MAX_MILLI),
    ) as i32
}

/// Accumulates a multiplicative two-finger pinch-to-zoom delta (`scale_milli` around `1000` =
/// `1.0x`) anchored at guest focal coordinates `(cx, cy)`.
pub fn push_pinch_zoom(scale_milli: u16, cx: u16, cy: u16) {
    if scale_milli == 0 {
        return;
    }
    let incoming =
        i32::from(scale_milli).clamp(PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_MAX_MILLI);
    if incoming == PINCH_ZOOM_SCALE_NEUTRAL_MILLI {
        return;
    }
    with_hid(|h| {
        let base = if h.has_pinch {
            h.pinch_scale_milli
        } else {
            PINCH_ZOOM_SCALE_NEUTRAL_MILLI
        };
        let combined = compose_pinch_scale_milli(base, incoming);
        h.pinch_scale_milli = combined;
        h.pinch_cx = i64::from(cx);
        h.pinch_cy = i64::from(cy);
        h.has_pinch = combined != PINCH_ZOOM_SCALE_NEUTRAL_MILLI;
    });
}

/// Pops accumulated `(scale_delta_milli, center_x, center_y)` pinch-zoom delta if queued.
pub fn pop_pinch_zoom() -> Option<(i32, i64, i64)> {
    with_hid(|h| {
        if !h.has_pinch {
            return None;
        }
        let out = (h.pinch_scale_milli, h.pinch_cx, h.pinch_cy);
        h.pinch_scale_milli = PINCH_ZOOM_SCALE_NEUTRAL_MILLI;
        h.has_pinch = false;
        Some(out)
    })
}

/// Returns `true` when any wheel, pinch-zoom, or viewport resize event awaits `EL0t` consumption.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) fn has_pending_gesture_or_resize() -> bool {
    with_hid(|h| h.has_wheel || h.has_pinch || h.pending_resize.is_some())
}

/// Records the latest host-requested fullscreen viewport `(width, height)` for `EL0t` Servo.
pub fn push_viewport_resize(width: u16, height: u16) {
    with_hid(|h| {
        h.pending_resize = Some((width, height));
    });
}

/// Pops the latest pending viewport resize `(width, height)`, if any.
pub fn pop_viewport_resize() -> Option<(i64, i64)> {
    with_hid(|h| {
        let (w, h_px) = h.pending_resize.take()?;
        Some((i64::from(w), i64::from(h_px)))
    })
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const MIN_VIEWPORT_DIM: u16 = 360;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const MAX_VIEWPORT_DIM: u16 = 1920;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const COBALT_BACKDROP_BGRX: u32 = 0x001D_4E9E;

/// Returns the validated active AVF framebuffer `(width, height)` inside `AVF_FB_MAX_BYTES`.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) fn active_avf_fb_dims() -> (usize, usize) {
    // SAFETY: Reads static `FB` dimensions configured by `hr_fb_init`/`hr_fb_set_mode`.
    let (rw, rh) = unsafe {
        (
            crate::framebuffer::hr_fb_width(),
            crate::framebuffer::hr_fb_height(),
        )
    };
    if rw > 0 && rh > 0 {
        let (w, h) = (rw as usize, rh as usize);
        if w.saturating_mul(h).saturating_mul(4) <= super::AVF_FB_MAX_BYTES {
            return (w, h);
        }
    }
    (super::desktop::DESKTOP_W, super::desktop::DESKTOP_H)
}

/// Outcome flags returned when applying a decoded [`super::protocol::AvfHidPacket`].
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) struct HidDispatchOutcome {
    pub(crate) request_full_fb: bool,
    pub(crate) console_bytes: Option<&'static [u8]>,
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn dispatch_avf_hid(
    kind: super::protocol::AvfHidKind,
    pkt: super::protocol::AvfHidPacket,
    extra: &[u8],
    console_rx: &mut super::protocol::ByteRing<2048>,
    rx_drops: &mut u64,
) -> HidDispatchOutcome {
    use super::protocol::AvfHidKind;
    const NEWLINE: u8 = b'\n';
    const PRIMARY_BTN: u16 = 1;
    let servo_mode = is_servo_desktop_active();
    let mut out = HidDispatchOutcome {
        request_full_fb: false,
        console_bytes: None,
    };
    match kind {
        AvfHidKind::KeyChar => {
            if servo_mode {
                push_direct_text_utf8(&[pkt.code]);
            } else if !console_rx.push(pkt.code) {
                *rx_drops = rx_drops.saturating_add(1);
            }
        }
        AvfHidKind::Scancode => push_raw_scancode(pkt.code),
        AvfHidKind::CommandLine => {
            let has_nl = extra.last().copied() == Some(NEWLINE);
            if servo_mode {
                push_ascii_bytes(extra);
                if !has_nl {
                    push_ascii_key(NEWLINE);
                }
            } else {
                console_rx.push_bytes(extra);
                if !has_nl && !console_rx.push(NEWLINE) {
                    *rx_drops = rx_drops.saturating_add(1);
                }
            }
        }
        AvfHidKind::MouseMove => {
            if servo_mode {
                push_mouse_event(pkt.x, pkt.y, pkt.buttons);
            } else {
                super::desktop::move_cursor(usize::from(pkt.x), usize::from(pkt.y));
                out.request_full_fb = true;
            }
        }
        AvfHidKind::TouchDown => {
            if servo_mode {
                let btns = if (pkt.buttons & 0x07) != 0 {
                    pkt.buttons & 0x07
                } else {
                    PRIMARY_BTN
                };
                push_mouse_event(pkt.x, pkt.y, btns);
            } else {
                let act = super::desktop::handle_tap(usize::from(pkt.x), usize::from(pkt.y));
                out.console_bytes = act.shell_command();
                out.request_full_fb = true;
            }
        }
        AvfHidKind::TouchUp => {
            if servo_mode {
                push_mouse_event(pkt.x, pkt.y, pkt.buttons & 0x07);
            }
        }
        AvfHidKind::Wheel => {
            if servo_mode {
                push_wheel_delta(pkt.x as i16, pkt.y as i16);
            }
        }
        AvfHidKind::SetViewport => {
            if apply_viewport_resize(pkt.x, pkt.y) {
                out.request_full_fb = true;
            }
        }
        AvfHidKind::TextUtf8 => {
            if servo_mode {
                push_direct_text_utf8(extra);
            } else {
                console_rx.push_bytes(extra);
            }
        }
        AvfHidKind::ReqFullFb => {
            if !servo_mode {
                super::desktop::mark_dirty();
            }
            out.request_full_fb = true;
        }
        AvfHidKind::ClockSync => {
            // SAFETY: Reads arch monotonic hardware timer counter (`cntvct_el0` / `rdtsc`).
            let mono_ns = unsafe { crate::cpu_local::ring3_posix::read_monotonic_clock_ns() };
            let _synced = apply_clock_sync(extra, mono_ns);
        }
        AvfHidKind::PinchZoom => {
            if servo_mode {
                push_pinch_zoom(pkt.buttons, pkt.x, pkt.y);
            }
        }
    }
    out
}

/// Applies a validated AVF framebuffer resize within the 16 MiB window and notifies `EL0t` Servo.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn apply_viewport_resize(width: u16, height: u16) -> bool {
    let w = (width.clamp(MIN_VIEWPORT_DIM, MAX_VIEWPORT_DIM)) & !7u16;
    let h = (height.clamp(MIN_VIEWPORT_DIM, 1080)) & !7u16;
    let total_bytes = usize::from(w) * usize::from(h) * 4;
    if total_bytes == 0 || total_bytes > super::AVF_FB_MAX_BYTES {
        return false;
    }
    // SAFETY: Framebuffer mode dimensions are read-only boot/mode state.
    let (cur_w, cur_h) = unsafe {
        (
            crate::framebuffer::hr_fb_width(),
            crate::framebuffer::hr_fb_height(),
        )
    };
    if cur_w == i64::from(w) && cur_h == i64::from(h) {
        return false;
    }
    if crate::framebuffer::hr_fb_set_mode(i64::from(w), i64::from(h), i64::from(w) * 4, 32) != 0 {
        return false;
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        // SAFETY: `total_bytes <= AVF_FB_MAX_BYTES` (`16 MiB` window at `AVF_FB_ADDR`).
        let fb = unsafe {
            core::slice::from_raw_parts_mut(
                super::AVF_FB_ADDR as *mut u32,
                usize::from(w) * usize::from(h),
            )
        };
        fb.fill(COBALT_BACKDROP_BGRX);
    }
    push_viewport_resize(w, h);
    true
}
