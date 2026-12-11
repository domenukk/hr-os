//! OASIS VirtIO 1.2 `virtio-vsock` (`0x1AF4:0x1053`) wire protocol, multiplexed AVF bridge
//! framing, and fast RLE32 dirty-rectangle framebuffer compression (`#![no_std]`).

use alloc::vec::Vec;
use core::mem::size_of;

pub const VIRTIO_PCI_DEVICE_ID_VSOCK: u16 = 0x1053;
pub const VIRTIO_VSOCK_QUEUE_RX: u16 = 0;
pub const VIRTIO_VSOCK_QUEUE_TX: u16 = 1;
pub const VIRTIO_VSOCK_QUEUE_EVENT: u16 = 2;

pub const VIRTIO_VSOCK_HOST_CID: u64 = 2;
pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;

pub const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
pub const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
pub const VIRTIO_VSOCK_OP_RST: u16 = 3;
pub const VIRTIO_VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VIRTIO_VSOCK_OP_RW: u16 = 5;
pub const VIRTIO_VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VIRTIO_VSOCK_OP_CREDIT_REQUEST: u16 = 7;

pub const VIRTIO_VSOCK_SHUTDOWN_RCV: u32 = 1;
pub const VIRTIO_VSOCK_SHUTDOWN_SEND: u32 = 2;

/// Well-known guest listening port on `virtio-vsock` for the multiplexed AVF host bridge.
pub const AVF_BRIDGE_VSOCK_PORT: u32 = 5000;

/// Multiplexed frame channels over vsock port 5000 (`AvfFrameHdr.channel`).
pub const AVF_CH_CONSOLE: u8 = 1;
pub const AVF_CH_FB_RECT: u8 = 2;
pub const AVF_CH_HID_INPUT: u8 = 3;
pub const AVF_CH_NET_REQ: u8 = 4;
pub const AVF_CH_NET_RESP: u8 = 5;
pub const AVF_CH_TELEMETRY: u8 = 6;
pub const AVF_CH_IME_STATE: u8 = 7;
pub const AVF_CH_CLIPBOARD: u8 = 8;

/// Framebuffer payload encodings (`AvfFbRectHdr.encoding`).
pub const AVF_FB_ENC_RAW_BGRX: u16 = 0;
pub const AVF_FB_ENC_RLE32_BGRX: u16 = 1;

/// HID input event kinds (`AvfHidPacket.kind`).
pub const AVF_HID_KEY_CHAR: u8 = 1;
pub const AVF_HID_MOUSE_MOVE: u8 = 2;
pub const AVF_HID_TOUCH_DOWN: u8 = 3;
pub const AVF_HID_TOUCH_UP: u8 = 4;
pub const AVF_HID_REQ_FULL_FB: u8 = 5;
pub const AVF_HID_COMMAND_LINE: u8 = 6;
pub const AVF_HID_SCANCODE: u8 = 7;
pub const AVF_HID_WHEEL: u8 = 8;
pub const AVF_HID_SET_VIEWPORT: u8 = 9;
pub const AVF_HID_TEXT_UTF8: u8 = 10;
pub const AVF_HID_CLOCK_SYNC: u8 = 11;
pub const AVF_HID_PINCH_ZOOM: u8 = 12;

/// Network bridge operations (`AvfNetReqHdr.op`).
pub const AVF_NET_OP_HTTP_GET: u8 = 1;
pub const AVF_NET_OP_DNS_LOOKUP: u8 = 2;
pub const AVF_NET_OP_TCP_PING: u8 = 3;
pub const AVF_NET_OP_NET_INFO: u8 = 4;
pub const AVF_NET_OP_RAW_HTTP: u8 = 5;

/// Continuation flag in [`AvfFrameHdr::flags`] indicating additional frames belong to the same
/// logical message (`NetReq`, `NetResp`, `Clipboard`). The final frame clears this bit.
pub const AVF_FRAME_FLAG_MORE: u8 = 0x01;

/// Symmetric per-frame payload wire ceiling (`512 KiB`) matching `AvfProtocol.MAX_FRAME_BYTES`.
/// Larger logical messages (`NetReq`, `NetResp`, `Clipboard`) stream across multiple chunks using
/// [`AVF_FRAME_FLAG_MORE`] with zero artificial message-size ceiling.
pub const MAX_AVF_FRAME_BYTES: usize = 512 * 1024;
pub const MAX_AVF_RX_FRAME_BYTES: usize = MAX_AVF_FRAME_BYTES;
pub const HTTP_OK_STATUS_MIN: u16 = 200;
pub const HTTP_OK_STATUS_MAX_EXCL: u16 = 400;

const BANNER_HTTP_OK: &str = "HTTP GET OK (wlan0)";
const BANNER_DNS_OK: &str = "DNS Resolved (wlan0)";
const BANNER_PING_OK: &str = "TCP Ping OK (wlan0)";
const BANNER_NETINFO_OK: &str = "Android AVF wlan0 Active";
const BANNER_RAW_HTTP_OK: &str = "Raw HTTP OK (wlan0)";
const BANNER_HTTP_ERR: &str = "HTTP ERR";
const BANNER_DNS_ERR: &str = "DNS ERR";
const BANNER_PING_ERR: &str = "PING ERR";
const BANNER_NETINFO_ERR: &str = "NETINFO ERR";
const BANNER_RAW_HTTP_ERR: &str = "RAW HTTP ERR";

/// Strongly-typed OASIS VirtIO 1.2 `virtio-vsock` header operations (`VirtioVsockHdr.op`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsockOp {
    Request = VIRTIO_VSOCK_OP_REQUEST,
    Response = VIRTIO_VSOCK_OP_RESPONSE,
    Rst = VIRTIO_VSOCK_OP_RST,
    Shutdown = VIRTIO_VSOCK_OP_SHUTDOWN,
    Rw = VIRTIO_VSOCK_OP_RW,
    CreditUpdate = VIRTIO_VSOCK_OP_CREDIT_UPDATE,
    CreditRequest = VIRTIO_VSOCK_OP_CREDIT_REQUEST,
}

impl VsockOp {
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            VIRTIO_VSOCK_OP_REQUEST => Some(Self::Request),
            VIRTIO_VSOCK_OP_RESPONSE => Some(Self::Response),
            VIRTIO_VSOCK_OP_RST => Some(Self::Rst),
            VIRTIO_VSOCK_OP_SHUTDOWN => Some(Self::Shutdown),
            VIRTIO_VSOCK_OP_RW => Some(Self::Rw),
            VIRTIO_VSOCK_OP_CREDIT_UPDATE => Some(Self::CreditUpdate),
            VIRTIO_VSOCK_OP_CREDIT_REQUEST => Some(Self::CreditRequest),
            _ => None,
        }
    }
}

/// Strongly-typed multiplexed AVF bridge channels (`AvfFrameHdr.channel`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvfChannel {
    Console = AVF_CH_CONSOLE,
    FbRect = AVF_CH_FB_RECT,
    HidInput = AVF_CH_HID_INPUT,
    NetReq = AVF_CH_NET_REQ,
    NetResp = AVF_CH_NET_RESP,
    Telemetry = AVF_CH_TELEMETRY,
    ImeState = AVF_CH_IME_STATE,
    Clipboard = AVF_CH_CLIPBOARD,
}

impl AvfChannel {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            AVF_CH_CONSOLE => Some(Self::Console),
            AVF_CH_FB_RECT => Some(Self::FbRect),
            AVF_CH_HID_INPUT => Some(Self::HidInput),
            AVF_CH_NET_REQ => Some(Self::NetReq),
            AVF_CH_NET_RESP => Some(Self::NetResp),
            AVF_CH_TELEMETRY => Some(Self::Telemetry),
            AVF_CH_IME_STATE => Some(Self::ImeState),
            AVF_CH_CLIPBOARD => Some(Self::Clipboard),
            _ => None,
        }
    }
}

/// Strongly-typed HID input event kinds (`AvfHidPacket.kind`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvfHidKind {
    KeyChar = AVF_HID_KEY_CHAR,
    MouseMove = AVF_HID_MOUSE_MOVE,
    TouchDown = AVF_HID_TOUCH_DOWN,
    TouchUp = AVF_HID_TOUCH_UP,
    ReqFullFb = AVF_HID_REQ_FULL_FB,
    CommandLine = AVF_HID_COMMAND_LINE,
    Scancode = AVF_HID_SCANCODE,
    Wheel = AVF_HID_WHEEL,
    SetViewport = AVF_HID_SET_VIEWPORT,
    TextUtf8 = AVF_HID_TEXT_UTF8,
    ClockSync = AVF_HID_CLOCK_SYNC,
    PinchZoom = AVF_HID_PINCH_ZOOM,
}

impl AvfHidKind {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            AVF_HID_KEY_CHAR => Some(Self::KeyChar),
            AVF_HID_MOUSE_MOVE => Some(Self::MouseMove),
            AVF_HID_TOUCH_DOWN => Some(Self::TouchDown),
            AVF_HID_TOUCH_UP => Some(Self::TouchUp),
            AVF_HID_REQ_FULL_FB => Some(Self::ReqFullFb),
            AVF_HID_COMMAND_LINE => Some(Self::CommandLine),
            AVF_HID_SCANCODE => Some(Self::Scancode),
            AVF_HID_WHEEL => Some(Self::Wheel),
            AVF_HID_SET_VIEWPORT => Some(Self::SetViewport),
            AVF_HID_TEXT_UTF8 => Some(Self::TextUtf8),
            AVF_HID_CLOCK_SYNC => Some(Self::ClockSync),
            AVF_HID_PINCH_ZOOM => Some(Self::PinchZoom),
            _ => None,
        }
    }
}

/// Strongly-typed AVF Wi-Fi network bridge operations.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvfNetOp {
    HttpGet = AVF_NET_OP_HTTP_GET,
    DnsLookup = AVF_NET_OP_DNS_LOOKUP,
    TcpPing = AVF_NET_OP_TCP_PING,
    NetInfo = AVF_NET_OP_NET_INFO,
    RawHttp = AVF_NET_OP_RAW_HTTP,
}

impl AvfNetOp {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_cli_op(op: i64) -> Option<Self> {
        match op {
            1 => Some(Self::HttpGet),
            2 => Some(Self::DnsLookup),
            3 => Some(Self::TcpPing),
            4 => Some(Self::NetInfo),
            _ => None,
        }
    }

    #[inline]
    pub const fn status_banner(self, status: u16) -> &'static str {
        let is_err =
            status != 0 && (status < HTTP_OK_STATUS_MIN || status >= HTTP_OK_STATUS_MAX_EXCL);
        if is_err {
            match self {
                Self::HttpGet => BANNER_HTTP_ERR,
                Self::DnsLookup => BANNER_DNS_ERR,
                Self::TcpPing => BANNER_PING_ERR,
                Self::NetInfo => BANNER_NETINFO_ERR,
                Self::RawHttp => BANNER_RAW_HTTP_ERR,
            }
        } else {
            match self {
                Self::HttpGet => BANNER_HTTP_OK,
                Self::DnsLookup => BANNER_DNS_OK,
                Self::TcpPing => BANNER_PING_OK,
                Self::NetInfo => BANNER_NETINFO_OK,
                Self::RawHttp => BANNER_RAW_HTTP_OK,
            }
        }
    }
}

pub const TELEMETRY_SNAPSHOT_BYTES: usize = 48;

/// Wall-clock timeout waiting for peer vsock TX credit (`6_000` ticks @ 1000 Hz = `6.0 s`).
pub const CREDIT_WAIT_TIMEOUT_TICKS: u64 = 6_000;
/// Interval between `OP_CREDIT_REQUEST` + `rxq` kick reprobes (`50` ticks @ 1000 Hz = `50 ms`).
pub const CREDIT_REPROBE_INTERVAL_TICKS: u64 = 50;
/// Hard safety cap on credit-wait spin iterations if hardware timer ticks ever stall.
pub const CREDIT_WAIT_MAX_SPINS: u32 = u32::MAX;

/// Next action for a peer-credit-exhausted `virtio-vsock` TX wait iteration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CreditWaitAction {
    Continue,
    Reprobe,
    Timeout,
}

#[inline]
pub const fn evaluate_credit_wait(
    start_ticks: u64,
    last_probe_ticks: u64,
    now_ticks: u64,
    spin_iter: u32,
) -> CreditWaitAction {
    if now_ticks.saturating_sub(start_ticks) >= CREDIT_WAIT_TIMEOUT_TICKS
        || spin_iter >= CREDIT_WAIT_MAX_SPINS
    {
        CreditWaitAction::Timeout
    } else if now_ticks.saturating_sub(last_probe_ticks) >= CREDIT_REPROBE_INTERVAL_TICKS {
        CreditWaitAction::Reprobe
    } else {
        CreditWaitAction::Continue
    }
}

const DIAG_HOST_CONNECTED_PORT: &str = "[HROS-AVF] vsock host connected port=";
const DIAG_FIELD_BUF_ALLOC: &str = " buf_alloc=";
const DIAG_FIELD_FWD: &str = " fwd=";
const DIAG_TX_CREDIT_ZERO_ALLOC: &str = "[HROS-AVF] vsock tx credit=0 alloc=";
const DIAG_FIELD_TX: &str = " tx=";
const DIAG_FIELD_PEER_FWD: &str = " pfwd=";
const DIAG_TXQ_TIMEOUT: &str = "[HROS-AVF] vsock txq timeout\r\n";
const DIAG_CTRL_TX_FAILED: &str = "[HROS-AVF] vsock ctrl tx failed op=";
const DIAG_VSOCK_READY_CID: &str = "[HROS-AVF] virtio-vsock ready cid=";
const DIAG_FIELD_PORT: &str = " port=";
const DIAG_VSOCK_PROBE_FAILED: &str = "[HROS-AVF] virtio-vsock probe failed\r\n";
const DIAG_CRLF: &str = "\r\n";

/// Strongly-typed UART0 diagnostic log fragments for the AVF `virtio-vsock` bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvfDiagText {
    HostConnectedPort,
    FieldBufAlloc,
    FieldFwd,
    TxCreditZeroAlloc,
    FieldTx,
    FieldPeerFwd,
    TxqTimeout,
    CtrlTxFailed,
    VsockReadyCid,
    FieldPort,
    VsockProbeFailed,
    Crlf,
}

impl AvfDiagText {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostConnectedPort => DIAG_HOST_CONNECTED_PORT,
            Self::FieldBufAlloc => DIAG_FIELD_BUF_ALLOC,
            Self::FieldFwd => DIAG_FIELD_FWD,
            Self::TxCreditZeroAlloc => DIAG_TX_CREDIT_ZERO_ALLOC,
            Self::FieldTx => DIAG_FIELD_TX,
            Self::FieldPeerFwd => DIAG_FIELD_PEER_FWD,
            Self::TxqTimeout => DIAG_TXQ_TIMEOUT,
            Self::CtrlTxFailed => DIAG_CTRL_TX_FAILED,
            Self::VsockReadyCid => DIAG_VSOCK_READY_CID,
            Self::FieldPort => DIAG_FIELD_PORT,
            Self::VsockProbeFailed => DIAG_VSOCK_PROBE_FAILED,
            Self::Crlf => DIAG_CRLF,
        }
    }
}

/// OASIS VirtIO 1.2 §5.10.6 `virtio_vsock_hdr` (44 bytes, packed little-endian).
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct VirtioVsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub sock_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

/// OASIS VirtIO 1.2 `virtio_vsock_event` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VirtioVsockEvent {
    pub id: u32,
}

/// 8-byte multiplexed frame header carried over the vsock byte stream.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AvfFrameHdr {
    pub channel: u8,
    pub flags: u8,
    pub seq: u16,
    pub len: u32,
}

impl AvfFrameHdr {
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        let s = self.seq.to_le_bytes();
        let l = self.len.to_le_bytes();
        [self.channel, self.flags, s[0], s[1], l[0], l[1], l[2], l[3]]
    }

    #[inline]
    pub const fn from_le_bytes(b: [u8; 8]) -> Self {
        Self {
            channel: b[0],
            flags: b[1],
            seq: u16::from_le_bytes([b[2], b[3]]),
            len: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

/// 16-byte dirty-rectangle descriptor preceding pixel payload on `AVF_CH_FB_RECT`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AvfFbRectHdr {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub fb_width: u16,
    pub fb_height: u16,
    pub encoding: u16,
    pub reserved: u16,
}

impl AvfFbRectHdr {
    #[inline]
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..2].copy_from_slice(&self.x.to_le_bytes());
        out[2..4].copy_from_slice(&self.y.to_le_bytes());
        out[4..6].copy_from_slice(&self.width.to_le_bytes());
        out[6..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..10].copy_from_slice(&self.fb_width.to_le_bytes());
        out[10..12].copy_from_slice(&self.fb_height.to_le_bytes());
        out[12..14].copy_from_slice(&self.encoding.to_le_bytes());
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }
}

/// 8-byte HID input packet on `AVF_CH_HID_INPUT`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AvfHidPacket {
    pub kind: u8,
    pub code: u8,
    pub buttons: u16,
    pub x: u16,
    pub y: u16,
}

impl AvfHidPacket {
    #[inline]
    pub const fn from_le_bytes(b: [u8; 8]) -> Self {
        Self {
            kind: b[0],
            code: b[1],
            buttons: u16::from_le_bytes([b[2], b[3]]),
            x: u16::from_le_bytes([b[4], b[5]]),
            y: u16::from_le_bytes([b[6], b[7]]),
        }
    }
}

const _: () = {
    assert!(size_of::<VirtioVsockHdr>() == 44);
    assert!(size_of::<VirtioVsockEvent>() == 4);
    assert!(size_of::<AvfFrameHdr>() == 8);
    assert!(size_of::<AvfFbRectHdr>() == 16);
    assert!(size_of::<AvfHidPacket>() == 8);
};

const RLE32_RGB_MASK_U32: u32 = 0x00FF_FFFF;
const RLE32_RGB_MASK_U64: u64 = 0x00FF_FFFF_00FF_FFFF;

#[inline(always)]
fn flush_rle32_run(out: &mut Vec<u8>, len: u16, rgb: u32) {
    let lb = len.to_le_bytes();
    out.extend_from_slice(&[
        lb[0],
        lb[1],
        ((rgb >> 16) & 0xFF) as u8,
        ((rgb >> 8) & 0xFF) as u8,
        (rgb & 0xFF) as u8,
    ]);
}

/// Encodes a sub-rectangle of `u32` `0x00RRGGBB` pixels into compact RLE32 pairs:
/// `[run_len: u16 LE, r: u8, g: u8, b: u8]` (5 bytes per homogeneous run, `run_len in 1..=65535`).
///
/// Scans solid runs 4 pixels (`2 × u64`) and 2 pixels (`1 × u64`) at a time with `u32` tail
/// handling while remaining bit-exact with scalar encoding (ignoring upper `0xFF00_0000` X/alpha).
pub fn encode_rect_rle32(
    fb_pixels: &[u32],
    fb_width: usize,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    out: &mut Vec<u8>,
) {
    if width == 0 || height == 0 || fb_width == 0 {
        return;
    }
    let mut has_run = false;
    let mut cur_rgb = 0u32;
    let mut cur_len = 0u16;
    let max_run = usize::from(u16::MAX);

    for row in 0..height {
        let base = (y + row).saturating_mul(fb_width).saturating_add(x);
        if base.saturating_add(width) > fb_pixels.len() {
            break;
        }
        let row_slice = &fb_pixels[base..base + width];
        let ptr = row_slice.as_ptr();
        let mut col = 0usize;
        while col < width {
            let rgb = row_slice[col] & RLE32_RGB_MASK_U32;
            let start_col = col;
            col += 1;
            if col < width && (row_slice[col] & RLE32_RGB_MASK_U32) == rgb {
                col += 1;
                let pair = u64::from(rgb) | (u64::from(rgb) << 32);
                while col + 4 <= width {
                    // SAFETY: `col + 4 <= row_slice.len()`, so both unaligned 8-byte loads stay in bounds.
                    let w0 =
                        unsafe { ptr.add(col).cast::<u64>().read_unaligned() } & RLE32_RGB_MASK_U64;
                    let w1 = unsafe { ptr.add(col + 2).cast::<u64>().read_unaligned() }
                        & RLE32_RGB_MASK_U64;
                    if w0 == pair && w1 == pair {
                        col += 4;
                    } else {
                        break;
                    }
                }
                while col + 2 <= width {
                    // SAFETY: `col + 2 <= row_slice.len()`, so the unaligned 8-byte load stays in bounds.
                    let w0 =
                        unsafe { ptr.add(col).cast::<u64>().read_unaligned() } & RLE32_RGB_MASK_U64;
                    if w0 == pair {
                        col += 2;
                    } else {
                        break;
                    }
                }
                while col < width && (row_slice[col] & RLE32_RGB_MASK_U32) == rgb {
                    col += 1;
                }
            }

            let mut run_rem = col - start_col;
            if has_run && rgb == cur_rgb {
                let room = max_run - usize::from(cur_len);
                if run_rem <= room {
                    cur_len += run_rem as u16;
                    run_rem = 0;
                } else {
                    flush_rle32_run(out, u16::MAX, cur_rgb);
                    run_rem -= room;
                    has_run = false;
                    cur_len = 0;
                }
            } else if has_run {
                flush_rle32_run(out, cur_len, cur_rgb);
                has_run = false;
                cur_len = 0;
            }
            while run_rem > max_run {
                flush_rle32_run(out, u16::MAX, rgb);
                run_rem -= max_run;
            }
            if run_rem > 0 {
                has_run = true;
                cur_rgb = rgb;
                cur_len = run_rem as u16;
            }
        }
    }
    if has_run {
        flush_rle32_run(out, cur_len, cur_rgb);
    }
}

#[cfg(any(test, target_arch = "aarch64"))]
pub(crate) struct ByteRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
    len: usize,
}

#[cfg(any(test, target_arch = "aarch64"))]
impl<const N: usize> ByteRing<N> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn push(&mut self, b: u8) -> bool {
        if self.len >= N {
            return false;
        }
        self.buf[self.tail] = b;
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        true
    }

    pub(crate) fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if !self.push(b) {
                break;
            }
        }
    }

    #[inline]
    pub(crate) fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(b)
    }
}

/// Stateful byte-stream demultiplexer reassembling `[AvfFrameHdr (8B), payload (len B)]` across
/// arbitrary `virtio-vsock` `OP_RW` packet boundaries.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) struct StreamDemux {
    hdr_buf: [u8; 8],
    hdr_pos: usize,
    cur_hdr: AvfFrameHdr,
    body_buf: Vec<u8>,
    skip_rem: usize,
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
impl StreamDemux {
    pub(crate) const fn new() -> Self {
        Self {
            hdr_buf: [0u8; 8],
            hdr_pos: 0,
            cur_hdr: AvfFrameHdr {
                channel: 0,
                flags: 0,
                seq: 0,
                len: 0,
            },
            body_buf: Vec::new(),
            skip_rem: 0,
        }
    }

    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    pub(crate) fn reset(&mut self) {
        self.hdr_pos = 0;
        self.body_buf.clear();
        self.skip_rem = 0;
    }

    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    pub(crate) fn feed(&mut self, mut input: &[u8], mut on_frame: impl FnMut(AvfFrameHdr, &[u8])) {
        while !input.is_empty() {
            if self.skip_rem > 0 {
                let drop_n = input.len().min(self.skip_rem);
                self.skip_rem -= drop_n;
                input = &input[drop_n..];
                continue;
            }
            if self.hdr_pos < 8 {
                let take = (8 - self.hdr_pos).min(input.len());
                self.hdr_buf[self.hdr_pos..self.hdr_pos + take].copy_from_slice(&input[..take]);
                self.hdr_pos += take;
                input = &input[take..];
                if self.hdr_pos == 8 {
                    let hdr = AvfFrameHdr::from_le_bytes(self.hdr_buf);
                    let plen = hdr.len as usize;
                    if plen == 0 {
                        self.hdr_pos = 0;
                        on_frame(hdr, &[]);
                    } else if plen > MAX_AVF_RX_FRAME_BYTES {
                        self.hdr_pos = 0;
                        self.skip_rem = plen;
                    } else {
                        self.cur_hdr = hdr;
                        self.body_buf.clear();
                        self.body_buf.reserve(plen);
                    }
                }
                continue;
            }
            let expected = self.cur_hdr.len as usize;
            let take = (expected - self.body_buf.len()).min(input.len());
            self.body_buf.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.body_buf.len() == expected {
                let hdr = self.cur_hdr;
                self.hdr_pos = 0;
                on_frame(hdr, &self.body_buf);
                self.body_buf.clear();
            }
        }
    }
}

/// Decodes RLE32 payload back into `u32` `0x00RRGGBB` pixels (used in unit tests).
#[cfg(test)]
pub fn decode_rle32(encoded: &[u8], expected_pixels: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(expected_pixels);
    let mut idx = 0usize;
    while idx + 5 <= encoded.len() && out.len() < expected_pixels {
        let run_len = u16::from_le_bytes([encoded[idx], encoded[idx + 1]]) as usize;
        let rgb = (u32::from(encoded[idx + 2]) << 16)
            | (u32::from(encoded[idx + 3]) << 8)
            | u32::from(encoded[idx + 4]);
        let take = run_len.min(expected_pixels - out.len());
        for _ in 0..take {
            out.push(rgb);
        }
        idx += 5;
    }
    out
}

#[cfg(test)]
mod rle32_parity_tests {
    use alloc::vec;

    use super::*;

    fn encode_rect_rle32_scalar_reference(
        fb_pixels: &[u32],
        fb_width: usize,
        x: usize,
        y: usize,
        width: usize,
        height: usize,
        out: &mut Vec<u8>,
    ) {
        if width == 0 || height == 0 || fb_width == 0 {
            return;
        }
        let mut has_run = false;
        let mut cur_rgb = 0u32;
        let mut cur_len = 0u16;
        for row in 0..height {
            let base = (y + row).saturating_mul(fb_width).saturating_add(x);
            if base.saturating_add(width) > fb_pixels.len() {
                break;
            }
            for &raw in &fb_pixels[base..base + width] {
                let rgb = raw & RLE32_RGB_MASK_U32;
                if has_run && rgb == cur_rgb && cur_len < u16::MAX {
                    cur_len += 1;
                } else {
                    if has_run {
                        flush_rle32_run(out, cur_len, cur_rgb);
                    }
                    has_run = true;
                    cur_rgb = rgb;
                    cur_len = 1;
                }
            }
        }
        if has_run {
            flush_rle32_run(out, cur_len, cur_rgb);
        }
    }

    fn assert_rle32_parity(fb: &[u32], fb_w: usize, x: usize, y: usize, w: usize, h: usize) {
        let mut fast_out = Vec::new();
        let mut ref_out = Vec::new();
        encode_rect_rle32(fb, fb_w, x, y, w, h, &mut fast_out);
        encode_rect_rle32_scalar_reference(fb, fb_w, x, y, w, h, &mut ref_out);
        assert_eq!(
            fast_out, ref_out,
            "RLE32 mismatch for rect ({x},{y} {w}x{h}) in fb_w={fb_w}"
        );
        let decoded = decode_rle32(&fast_out, w * h);
        let mut expected = Vec::with_capacity(w * h);
        for row in 0..h {
            let base = (y + row) * fb_w + x;
            if base + w > fb.len() {
                break;
            }
            for &px in &fb[base..base + w] {
                expected.push(px & RLE32_RGB_MASK_U32);
            }
        }
        assert_eq!(decoded, expected);
    }

    #[test]
    fn test_encode_rect_rle32_bit_exact_parity_solid_alternating_odd_and_random() {
        // 1. Solid rectangle crossing u16::MAX (65535) boundary with mixed upper X/alpha bytes.
        let mut solid = vec![0x0012_3456u32; 300 * 260];
        for (i, px) in solid.iter_mut().enumerate() {
            *px |= ((i as u32) & 0xFF) << 24;
        }
        assert_rle32_parity(&solid, 300, 0, 0, 300, 260);
        // Odd x-offset and odd width sub-rect inside solid frame (unaligned u64 loads).
        assert_rle32_parity(&solid, 300, 3, 5, 137, 251);

        // 2. Alternating 1px, 2px, 3px, and 5px stripes across odd widths.
        for period in [1usize, 2, 3, 5, 7] {
            let mut alt = vec![0u32; 73 * 19];
            for (i, px) in alt.iter_mut().enumerate() {
                *px = if (i / period).is_multiple_of(2) {
                    0xFFAA_BBCC
                } else {
                    0x0011_2233
                };
            }
            assert_rle32_parity(&alt, 73, 1, 2, 71, 15);
            assert_rle32_parity(&alt, 73, 0, 0, 1, 19);
        }

        // 3. Deterministic pseudo-random pixels with varying run lengths (0..13px).
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u32 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u32
        };
        let mut rnd = vec![0u32; 113 * 47];
        let mut idx = 0usize;
        while idx < rnd.len() {
            let color = next_u32();
            let run = ((next_u32() as usize) % 13) + 1;
            let end = (idx + run).min(rnd.len());
            for slot in &mut rnd[idx..end] {
                let alpha = (next_u32() & 0xFF) << 24;
                *slot = (color & RLE32_RGB_MASK_U32) | alpha;
            }
            idx = end;
        }
        assert_rle32_parity(&rnd, 113, 0, 0, 113, 47);
        assert_rle32_parity(&rnd, 113, 5, 3, 97, 41);
        assert_rle32_parity(&rnd, 113, 112, 46, 1, 1);

        // 4. Empty / degenerate rectangles produce 0 bytes.
        let mut empty_out = Vec::new();
        encode_rect_rle32(&rnd, 113, 0, 0, 0, 10, &mut empty_out);
        encode_rect_rle32(&rnd, 113, 0, 0, 10, 0, &mut empty_out);
        encode_rect_rle32(&rnd, 0, 0, 0, 10, 10, &mut empty_out);
        assert!(empty_out.is_empty());
    }
}
