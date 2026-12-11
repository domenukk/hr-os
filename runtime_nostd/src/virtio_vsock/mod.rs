//! OASIS VirtIO 1.2 `virtio-vsock` (`0x1AF4:0x1053`) multiplexed Android AVF / pKVM bridge.
//!
//! Coordinates stream port `5000` framing across bidirectional `HR> ` serial console,
//! RLE32 `800x600` desktop framebuffer strips, touch/key/command HID events, synchronous
//! `wlan0` network bridge RPCs (`netinfo`, `fetch`, `dns`, `ping`, raw HTTP), and binary telemetry.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub mod desktop;
pub mod fdt_pci;
pub mod hid;
mod net_rpc;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) mod pci_transport;
pub mod protocol;

pub(crate) use net_rpc::{avf_driver_counters, avf_raw_http_fetch};
pub use net_rpc::{hr_avf_net_request, hr_avf_poll, hr_avf_present_desktop};

#[cfg(test)]
mod tests;

use desktop::DesktopMetrics;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use desktop::{DESKTOP_H, DESKTOP_W};
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) use pci_transport::uart0_write_byte;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use pci_transport::{
    uart0_has_rx, uart0_try_read_byte, uart0_write_str, uart0_write_u64, VsockPciHw,
    VSOCK_CHUNK_BYTES,
};
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use protocol::{
    evaluate_credit_wait, AvfDiagText, AvfFbRectHdr, CreditWaitAction, VirtioVsockHdr, VsockOp,
    AVF_BRIDGE_VSOCK_PORT, AVF_FB_ENC_RAW_BGRX, AVF_FB_ENC_RLE32_BGRX, MAX_AVF_FRAME_BYTES,
    VIRTIO_VSOCK_SHUTDOWN_SEND, VIRTIO_VSOCK_TYPE_STREAM,
};
use protocol::{AvfChannel, TELEMETRY_SNAPSHOT_BYTES};
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
use protocol::{AvfFrameHdr, AvfHidKind, AvfHidPacket, AVF_FRAME_FLAG_MORE};

/// AVF guest RAM physical/identity base (`crosvm` AArch64 places DRAM at `2 GiB`).
pub const AVF_RAM_BASE: usize = 0x8000_0000;
/// AVF linear 32-bpp framebuffer base (`16 MiB` Normal-WB window `0x8F00_0000..0x9000_0000`,
/// strictly between kernel `__bss_end <= 0x8800_0000` and `HIGH_HEAP_ARENA` `0x9000_0000..0xBD00_0000`).
pub const AVF_FB_ADDR: u64 = 0x8F00_0000;
/// Hard byte ceiling of the AVF framebuffer window (`0x8F00_0000..0x9000_0000`, supports up to 1920×1080×4+).
pub const AVF_FB_MAX_BYTES: usize = 16 * 1024 * 1024;
/// AVF buddy physical frame pool (`896 MiB` = `229,376` frames at `0xC400_0000..0xFC00_0000`,
/// disjoint from `HIGH_HEAP_ARENA` `0x9000_0000..0xBD00_0000`, `0xC000_0000` blk scratch, and FDT).
pub const AVF_BUDDY_BASE: u64 = 0xC400_0000;
pub const AVF_BUDDY_END: u64 = 0xFC00_0000;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const LOCAL_BUF_ALLOC: u32 = 64 * 1024;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const CREDIT_UPDATE_THRESHOLD: u32 = 16 * 1024;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const DESKTOP_STRIP_ROWS: usize = 100;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const RLE_ENCODE_INIT_CAP: usize = 32 * 1024;

#[cfg(any(test, target_arch = "aarch64"))]
const CONSOLE_RX_CAP: usize = 2048;
#[cfg(target_arch = "aarch64")]
const CONSOLE_TX_CAP: usize = 4096;
#[cfg(target_arch = "aarch64")]
const CONSOLE_FLUSH_THRESHOLD: usize = 256;
#[cfg(target_arch = "aarch64")]
const NEWLINE_BYTE: u8 = b'\n';
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const HID_PACKET_HDR_BYTES: usize = 8;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const NET_RESP_HDR_BYTES: usize = 4;

const DEFAULT_HEAP_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
const NET_TIMEOUT_TICKS: u64 = 12_000;
const NET_TIMEOUT_SPINS: u32 = 120_000_000;
const ENOTCONN: i64 = 107;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const NET_REQ_CHUNK_PAYLOAD_MAX: usize = MAX_AVF_FRAME_BYTES - 16;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const DESKTOP_MIN_FRAME_TICKS: u64 = 33;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const DESKTOP_TICK_INTERVAL: u64 = 1000;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const TELEMETRY_MIN_INTERVAL_TICKS: u64 = 500;

const ERR_MSG_BRIDGE_DISCONNECTED: &[u8] = b"AVF host bridge not connected (start AvfBridge)\n";
const ERR_MSG_NET_TIMEOUT: &[u8] = b"AVF network request timed out\n";

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline]
unsafe fn log_diag(msg: AvfDiagText) {
    uart0_write_str(msg.as_str());
}

static AVF_PLATFORM: AtomicBool = AtomicBool::new(false);
static AVF_FDT_PA: AtomicU64 = AtomicU64::new(0);
static AVF_GUEST_CID: AtomicU64 = AtomicU64::new(0);
static AVF_BOOT_TICKS_BASE: AtomicU64 = AtomicU64::new(0);
static AVF_LOCK_DEFERRALS: AtomicU64 = AtomicU64::new(0);
static VSOCK_LOCK: AtomicBool = AtomicBool::new(false);

/// Records Android AVF / `crosvm` platform mode and FDT physical address from `boot_avf_aarch64.s`.
#[no_mangle]
pub extern "C" fn hr_aarch64_set_avf_boot_info(fdt_pa: u64) {
    AVF_FDT_PA.store(fdt_pa, Ordering::Release);
    AVF_PLATFORM.store(true, Ordering::Release);
}

/// Returns `true` when booted via `boot/boot_avf_aarch64.s` under Android AVF / pKVM.
#[inline(always)]
pub fn is_avf_platform() -> bool {
    AVF_PLATFORM.load(Ordering::Acquire)
}

/// Returns `1` when executing under Android AVF / pKVM, `0` otherwise.
#[no_mangle]
pub extern "C" fn hr_avf_is_active() -> i64 {
    i64::from(is_avf_platform())
}

/// Returns the negotiated `virtio-vsock` guest CID (or `0` if not initialized).
#[no_mangle]
pub extern "C" fn hr_avf_cid() -> i64 {
    AVF_GUEST_CID.load(Ordering::Acquire) as i64
}

/// Returns the FDT physical address recorded during AVF early boot (`0` on non-AVF platforms).
pub fn avf_fdt_phys() -> u64 {
    AVF_FDT_PA.load(Ordering::Acquire)
}

#[cfg(any(test, target_arch = "aarch64"))]
pub(crate) use protocol::ByteRing;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) use protocol::StreamDemux;

pub(crate) fn encode_telemetry_snapshot(m: DesktopMetrics) -> [u8; TELEMETRY_SNAPSHOT_BYTES] {
    let mut out = [0u8; TELEMETRY_SNAPSHOT_BYTES];
    out[0..8].copy_from_slice(&m.guest_cid.to_le_bytes());
    out[8..16].copy_from_slice(&m.ticks.to_le_bytes());
    out[16..24].copy_from_slice(&m.heap_used.to_le_bytes());
    out[24..32].copy_from_slice(&m.rx_bytes.to_le_bytes());
    out[32..40].copy_from_slice(&m.tx_bytes.to_le_bytes());
    out[40..48].copy_from_slice(&m.frames_sent.to_le_bytes());
    out
}

// ─── Shared Bridge State ─────────────────────────────────────────────────────

struct NetResponseSlot {
    ready: bool,
    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    oom_failed: bool,
    req_id: u16,
    status: u16,
    len: usize,
    buf: Vec<u8>,
}

impl NetResponseSlot {
    const fn new() -> Self {
        Self {
            ready: false,
            #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
            oom_failed: false,
            req_id: 0,
            status: 0,
            len: 0,
            buf: Vec::new(),
        }
    }

    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    fn reset(&mut self) {
        self.ready = false;
        self.oom_failed = false;
        self.req_id = 0;
        self.status = 0;
        self.len = 0;
        self.buf.clear();
    }
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[derive(Copy, Clone, Eq, PartialEq)]
enum SendStreamResult {
    Ok,
    NotStarted,
    PartialErr,
}

struct BridgeState {
    initialized: bool,
    connected: bool,
    guest_cid: u64,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    peer_cid: u64,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    peer_port: u32,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    peer_buf_alloc: u32,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    peer_fwd_cnt: u32,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    tx_cnt: u32,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fwd_cnt: u32,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    last_sent_fwd_cnt: u32,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    tx_seq: u16,
    next_net_req_id: u16,
    rx_bytes_total: u64,
    tx_bytes_total: u64,
    rx_drops: u64,
    tx_errors: u64,
    frames_sent: u64,
    net_ops: u64,
    net_bytes: u64,
    fb_bytes: u64,
    hid_events: u64,
    console_bytes: u64,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    last_desktop_tick: u64,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    last_telemetry_tick: u64,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    rle_scratch: Vec<u8>,
    pending_full_fb: bool,
    #[cfg(any(test, target_arch = "aarch64"))]
    console_rx: ByteRing<CONSOLE_RX_CAP>,
    #[cfg(target_arch = "aarch64")]
    console_tx: [u8; CONSOLE_TX_CAP],
    #[cfg(target_arch = "aarch64")]
    console_tx_len: usize,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    demux: StreamDemux,
    net_resp: NetResponseSlot,
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    hw: Option<VsockPciHw>,
}

impl BridgeState {
    pub(crate) const fn new() -> Self {
        Self {
            initialized: false,
            connected: false,
            guest_cid: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            peer_cid: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            peer_port: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            peer_buf_alloc: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            peer_fwd_cnt: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            tx_cnt: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            fwd_cnt: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            last_sent_fwd_cnt: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            tx_seq: 0,
            next_net_req_id: 1,
            rx_bytes_total: 0,
            tx_bytes_total: 0,
            rx_drops: 0,
            tx_errors: 0,
            frames_sent: 0,
            net_ops: 0,
            net_bytes: 0,
            fb_bytes: 0,
            hid_events: 0,
            console_bytes: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            last_desktop_tick: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            last_telemetry_tick: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            rle_scratch: Vec::new(),
            pending_full_fb: false,
            #[cfg(any(test, target_arch = "aarch64"))]
            console_rx: ByteRing::new(),
            #[cfg(target_arch = "aarch64")]
            console_tx: [0u8; CONSOLE_TX_CAP],
            #[cfg(target_arch = "aarch64")]
            console_tx_len: 0,
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            demux: StreamDemux::new(),
            net_resp: NetResponseSlot::new(),
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            hw: None,
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn queue_console_tx(&mut self, b: u8) {
        if self.console_tx_len >= CONSOLE_TX_CAP {
            let keep = CONSOLE_TX_CAP / 2;
            self.console_tx.copy_within(CONSOLE_TX_CAP - keep.., 0);
            self.console_tx_len = keep;
        }
        self.console_tx[self.console_tx_len] = b;
        self.console_tx_len += 1;
    }

    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    pub(crate) fn handle_demuxed_frame(&mut self, hdr: AvfFrameHdr, payload: &[u8]) {
        let Some(channel) = AvfChannel::from_u8(hdr.channel) else {
            self.rx_drops = self.rx_drops.saturating_add(1);
            return;
        };
        match channel {
            AvfChannel::Console => {
                self.console_bytes = self.console_bytes.saturating_add(payload.len() as u64);
                self.console_rx.push_bytes(payload);
            }
            AvfChannel::HidInput => {
                if payload.len() < HID_PACKET_HDR_BYTES {
                    self.rx_drops = self.rx_drops.saturating_add(1);
                    return;
                }
                self.hid_events = self.hid_events.saturating_add(1);
                let mut raw = [0u8; HID_PACKET_HDR_BYTES];
                raw.copy_from_slice(&payload[..HID_PACKET_HDR_BYTES]);
                let pkt = AvfHidPacket::from_le_bytes(raw);
                let Some(kind) = AvfHidKind::from_u8(pkt.kind) else {
                    self.rx_drops = self.rx_drops.saturating_add(1);
                    return;
                };
                let outcome = hid::dispatch_avf_hid(
                    kind,
                    pkt,
                    &payload[HID_PACKET_HDR_BYTES..],
                    &mut self.console_rx,
                    &mut self.rx_drops,
                );
                if let Some(cmd_bytes) = outcome.console_bytes {
                    self.console_rx.push_bytes(cmd_bytes);
                }
                if outcome.request_full_fb {
                    self.pending_full_fb = true;
                }
            }
            AvfChannel::NetResp => {
                if payload.len() < NET_RESP_HDR_BYTES {
                    self.rx_drops = self.rx_drops.saturating_add(1);
                    return;
                }
                let status = u16::from_le_bytes([payload[0], payload[1]]);
                let req_id = u16::from_le_bytes([payload[2], payload[3]]);
                let body = &payload[NET_RESP_HDR_BYTES..];
                let has_more = (hdr.flags & AVF_FRAME_FLAG_MORE) != 0;
                if self.net_resp.req_id != req_id || self.net_resp.ready {
                    self.net_resp.buf.clear();
                    self.net_resp.len = 0;
                    self.net_resp.req_id = req_id;
                    self.net_resp.status = status;
                    self.net_resp.oom_failed = false;
                    self.net_resp.ready = false;
                }
                if self.net_resp.oom_failed {
                    if !has_more {
                        self.net_resp.buf.clear();
                        self.net_resp.len = 0;
                        self.net_resp.status = 507;
                        self.net_resp.ready = true;
                    }
                    return;
                }
                if let Err(_oom) = self.net_resp.buf.try_reserve(body.len()) {
                    self.rx_drops = self.rx_drops.saturating_add(1);
                    self.net_resp.buf.clear();
                    self.net_resp.len = 0;
                    self.net_resp.status = 507;
                    self.net_resp.oom_failed = true;
                    self.net_resp.ready = !has_more;
                    return;
                }
                self.net_resp.buf.extend_from_slice(body);
                self.net_resp.len = self.net_resp.buf.len();
                self.net_bytes = self.net_bytes.saturating_add(body.len() as u64);
                if !has_more {
                    self.net_ops = self.net_ops.saturating_add(1);
                    self.net_resp.ready = true;
                }
            }
            AvfChannel::FbRect
            | AvfChannel::NetReq
            | AvfChannel::Telemetry
            | AvfChannel::ImeState
            | AvfChannel::Clipboard => {
                self.rx_drops = self.rx_drops.saturating_add(1);
            }
        }
    }

    fn metrics(&self, ticks: u64) -> DesktopMetrics {
        let base = AVF_BOOT_TICKS_BASE.load(Ordering::Relaxed);
        #[cfg(target_os = "none")]
        let proc_count = {
            let ptr =
                crate::hw_io::translate_addr(libhr_common::kernel_layout::MEM_PROC_COUNT as i64)
                    as *const u32;
            // SAFETY: `MEM_PROC_COUNT` is inside the mapped kernel table window.
            unsafe { core::ptr::read_volatile(ptr) }.max(1)
        };
        #[cfg(not(target_os = "none"))]
        let proc_count = 1u32;
        DesktopMetrics {
            guest_cid: self.guest_cid,
            ticks: ticks.saturating_sub(base),
            heap_used: crate::allocator::ALLOC_USED_BYTES.load(Ordering::Relaxed) as u64,
            heap_total: DEFAULT_HEAP_TOTAL_BYTES,
            proc_count,
            rx_bytes: self.rx_bytes_total,
            tx_bytes: self.tx_bytes_total,
            frames_sent: self.frames_sent,
            connected: self.connected,
        }
    }
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl BridgeState {
    fn make_hdr(
        &self,
        dst_cid: u64,
        dst_port: u32,
        op: VsockOp,
        len: u32,
        flags: u32,
    ) -> VirtioVsockHdr {
        VirtioVsockHdr {
            src_cid: self.guest_cid,
            dst_cid,
            src_port: AVF_BRIDGE_VSOCK_PORT,
            dst_port,
            len,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: op.as_u16(),
            flags,
            buf_alloc: LOCAL_BUF_ALLOC,
            fwd_cnt: self.fwd_cnt,
        }
    }

    #[inline]
    fn update_peer_credit(&mut self, buf_alloc: u32, fwd_cnt: u32) {
        self.peer_buf_alloc = buf_alloc;
        if (fwd_cnt.wrapping_sub(self.peer_fwd_cnt) as i32) > 0 {
            self.peer_fwd_cnt = fwd_cnt;
        }
    }

    fn send_ctrl(&mut self, dst_cid: u64, dst_port: u32, op: VsockOp, flags: u32) {
        let hdr = self.make_hdr(dst_cid, dst_port, op, 0, flags);
        if let Some(hw) = self.hw.as_mut() {
            // SAFETY: Serialized under `VSOCK_LOCK`.
            let ok = unsafe { hw.send_packet(hdr, &[]) };
            if !ok {
                self.tx_errors = self.tx_errors.saturating_add(1);
                // SAFETY: Lock-free UART0 diagnostic.
                unsafe {
                    log_diag(AvfDiagText::CtrlTxFailed);
                    uart0_write_u64(u64::from(op.as_u16()));
                    log_diag(AvfDiagText::Crlf);
                }
            }
        }
    }

    fn drain_rx_queue(&mut self) {
        let mut notify_rx = false;
        let mut local_copy = [0u8; VSOCK_CHUNK_BYTES];
        loop {
            let popped = if let Some(hw) = self.hw.as_mut() {
                // SAFETY: Serialized under `VSOCK_LOCK`.
                unsafe { hw.pop_rx(&mut local_copy) }
            } else {
                return;
            };
            let Some((hdr, len)) = popped else {
                break;
            };
            notify_rx = true;

            let Some(op) = VsockOp::from_u16(hdr.op) else {
                self.rx_drops = self.rx_drops.saturating_add(1);
                continue;
            };
            let src_cid = hdr.src_cid;
            let src_port = hdr.src_port;
            let dst_port = hdr.dst_port;
            let flags = hdr.flags;
            let buf_alloc = hdr.buf_alloc;
            let fwd_cnt = hdr.fwd_cnt;

            match op {
                VsockOp::Request => {
                    if dst_port == AVF_BRIDGE_VSOCK_PORT {
                        if self.connected
                            && (self.peer_cid != src_cid || self.peer_port != src_port)
                        {
                            let old_cid = self.peer_cid;
                            let old_port = self.peer_port;
                            self.send_ctrl(old_cid, old_port, VsockOp::Rst, 0);
                        }
                        self.peer_cid = src_cid;
                        self.peer_port = src_port;
                        self.peer_buf_alloc = buf_alloc;
                        self.peer_fwd_cnt = fwd_cnt;
                        self.tx_cnt = 0;
                        self.fwd_cnt = 0;
                        self.last_sent_fwd_cnt = 0;
                        self.connected = true;
                        self.demux.reset();
                        self.net_resp.reset();
                        self.pending_full_fb = true;
                        desktop::mark_dirty();
                        self.send_ctrl(src_cid, src_port, VsockOp::Response, 0);
                        // SAFETY: Direct UART0 print without re-entering `VSOCK_LOCK`.
                        unsafe {
                            log_diag(AvfDiagText::HostConnectedPort);
                            uart0_write_u64(u64::from(src_port));
                            log_diag(AvfDiagText::FieldBufAlloc);
                            uart0_write_u64(u64::from(buf_alloc));
                            log_diag(AvfDiagText::FieldFwd);
                            uart0_write_u64(u64::from(fwd_cnt));
                            log_diag(AvfDiagText::Crlf);
                        }
                    } else {
                        self.send_ctrl(src_cid, src_port, VsockOp::Rst, 0);
                    }
                }
                VsockOp::CreditUpdate => {
                    if self.connected && src_cid == self.peer_cid && src_port == self.peer_port {
                        self.update_peer_credit(buf_alloc, fwd_cnt);
                    }
                }
                VsockOp::CreditRequest => {
                    if self.connected && src_cid == self.peer_cid && src_port == self.peer_port {
                        self.last_sent_fwd_cnt = self.fwd_cnt;
                        self.send_ctrl(src_cid, src_port, VsockOp::CreditUpdate, 0);
                    }
                }
                VsockOp::Shutdown => {
                    if self.connected
                        && src_cid == self.peer_cid
                        && src_port == self.peer_port
                        && (flags & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0
                    {
                        self.connected = false;
                        self.net_resp.reset();
                        self.send_ctrl(src_cid, src_port, VsockOp::Rst, 0);
                    }
                }
                VsockOp::Rst => {
                    if self.connected && src_cid == self.peer_cid && src_port == self.peer_port {
                        self.connected = false;
                        self.net_resp.reset();
                    }
                }
                VsockOp::Rw => {
                    if self.connected && src_cid == self.peer_cid && src_port == self.peer_port {
                        self.update_peer_credit(buf_alloc, fwd_cnt);
                        self.fwd_cnt = self.fwd_cnt.wrapping_add(len as u32);
                        self.rx_bytes_total = self.rx_bytes_total.saturating_add(len as u64);
                        let demux_ptr = &raw mut self.demux;
                        // SAFETY: `handle_demuxed_frame` never accesses `self.demux`.
                        unsafe {
                            (*demux_ptr).feed(&local_copy[..len], |fhdr, body| {
                                self.handle_demuxed_frame(fhdr, body);
                            });
                        }
                        if self.fwd_cnt.wrapping_sub(self.last_sent_fwd_cnt)
                            >= CREDIT_UPDATE_THRESHOLD
                        {
                            self.last_sent_fwd_cnt = self.fwd_cnt;
                            self.send_ctrl(src_cid, src_port, VsockOp::CreditUpdate, 0);
                        }
                    }
                }
                VsockOp::Response => {}
            }
        }
        if let Some(hw) = self.hw.as_mut() {
            // SAFETY: Serialized under `VSOCK_LOCK`.
            unsafe {
                hw.drain_events();
                if notify_rx {
                    hw.notify_rx();
                }
            }
        }
    }

    fn peer_credit_avail(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    fn send_stream_bytes(&mut self, mut data: &[u8]) -> SendStreamResult {
        if !self.connected || self.hw.is_none() {
            return SendStreamResult::NotStarted;
        }
        let mut wrote_any = false;
        while !data.is_empty() {
            // Drain incoming RX packets (especially host OP_CREDIT_UPDATE replies) before every TX
            // so vhost-vsock never stalls on a full 32-slot guest RX queue during multi-chunk bursts.
            self.drain_rx_queue();
            if !self.connected {
                return if wrote_any {
                    SendStreamResult::PartialErr
                } else {
                    SendStreamResult::NotStarted
                };
            }
            let mut avail = self.peer_credit_avail();
            if avail == 0 {
                let pcid = self.peer_cid;
                let pport = self.peer_port;
                let start_ticks = read_ticks_u64();
                let mut last_probe_ticks = start_ticks;
                let mut spin_iter: u32 = 0;
                self.send_ctrl(pcid, pport, VsockOp::CreditRequest, 0);
                loop {
                    if !self.connected {
                        return if wrote_any {
                            SendStreamResult::PartialErr
                        } else {
                            SendStreamResult::NotStarted
                        };
                    }
                    self.drain_rx_queue();
                    avail = self.peer_credit_avail();
                    if avail > 0 {
                        break;
                    }
                    spin_iter = spin_iter.saturating_add(1);
                    let now_ticks = read_ticks_u64();
                    match evaluate_credit_wait(start_ticks, last_probe_ticks, now_ticks, spin_iter)
                    {
                        CreditWaitAction::Timeout => break,
                        CreditWaitAction::Reprobe => {
                            last_probe_ticks = now_ticks;
                            if let Some(hw) = self.hw.as_mut() {
                                // SAFETY: Serialized under `VSOCK_LOCK`; wakes Linux 5.10 vhost-vsock rxq.
                                unsafe { hw.notify_rx() };
                            }
                            self.send_ctrl(pcid, pport, VsockOp::CreditRequest, 0);
                        }
                        CreditWaitAction::Continue => core::hint::spin_loop(),
                    }
                }
                if avail == 0 {
                    self.tx_errors = self.tx_errors.saturating_add(1);
                    // SAFETY: Lock-free direct UART0 diagnostic on peer credit exhaustion.
                    unsafe {
                        log_diag(AvfDiagText::TxCreditZeroAlloc);
                        uart0_write_u64(u64::from(self.peer_buf_alloc));
                        log_diag(AvfDiagText::FieldTx);
                        uart0_write_u64(u64::from(self.tx_cnt));
                        log_diag(AvfDiagText::FieldPeerFwd);
                        uart0_write_u64(u64::from(self.peer_fwd_cnt));
                        log_diag(AvfDiagText::Crlf);
                    }
                    return if wrote_any {
                        SendStreamResult::PartialErr
                    } else {
                        SendStreamResult::NotStarted
                    };
                }
            }
            let chunk_len = data.len().min(VSOCK_CHUNK_BYTES).min(avail as usize);
            let hdr = self.make_hdr(
                self.peer_cid,
                self.peer_port,
                VsockOp::Rw,
                chunk_len as u32,
                0,
            );
            let sent = if let Some(hw) = self.hw.as_mut() {
                // SAFETY: Serialized under `VSOCK_LOCK`.
                unsafe { hw.send_packet(hdr, &data[..chunk_len]) }
            } else {
                false
            };
            if !sent {
                self.tx_errors = self.tx_errors.saturating_add(1);
                // SAFETY: Lock-free direct UART0 diagnostic on TX timeout.
                unsafe {
                    log_diag(AvfDiagText::TxqTimeout);
                }
                return if wrote_any {
                    SendStreamResult::PartialErr
                } else {
                    SendStreamResult::NotStarted
                };
            }
            wrote_any = true;
            self.tx_cnt = self.tx_cnt.wrapping_add(chunk_len as u32);
            self.tx_bytes_total = self.tx_bytes_total.saturating_add(chunk_len as u64);
            data = &data[chunk_len..];
        }
        SendStreamResult::Ok
    }

    fn send_frame(&mut self, channel: AvfChannel, parts: &[&[u8]]) -> bool {
        self.send_frame_with_flags(channel, 0, parts)
    }

    fn send_frame_with_flags(&mut self, channel: AvfChannel, flags: u8, parts: &[&[u8]]) -> bool {
        let total_len: usize = parts.iter().map(|p| p.len()).sum();
        let hdr = AvfFrameHdr {
            channel: channel.as_u8(),
            flags,
            seq: self.tx_seq,
            len: total_len as u32,
        };
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let hdr_bytes = hdr.to_le_bytes();

        let mut stage = [0u8; VSOCK_CHUNK_BYTES];
        let mut stage_len = hdr_bytes.len();
        stage[..stage_len].copy_from_slice(&hdr_bytes);
        let mut sent_any = false;

        for part in parts {
            let mut slice = *part;
            while !slice.is_empty() {
                let space = VSOCK_CHUNK_BYTES - stage_len;
                let take = space.min(slice.len());
                stage[stage_len..stage_len + take].copy_from_slice(&slice[..take]);
                stage_len += take;
                slice = &slice[take..];
                if stage_len == VSOCK_CHUNK_BYTES {
                    match self.send_stream_bytes(&stage) {
                        SendStreamResult::Ok => {
                            sent_any = true;
                            stage_len = 0;
                        }
                        SendStreamResult::PartialErr => {
                            self.tx_errors = self.tx_errors.saturating_add(1);
                            self.abort_connection_on_partial_tx();
                            return false;
                        }
                        SendStreamResult::NotStarted => {
                            self.tx_errors = self.tx_errors.saturating_add(1);
                            if sent_any {
                                self.abort_connection_on_partial_tx();
                            }
                            return false;
                        }
                    }
                }
            }
        }
        if stage_len > 0 {
            match self.send_stream_bytes(&stage[..stage_len]) {
                SendStreamResult::Ok => {}
                SendStreamResult::PartialErr => {
                    self.tx_errors = self.tx_errors.saturating_add(1);
                    self.abort_connection_on_partial_tx();
                    return false;
                }
                SendStreamResult::NotStarted => {
                    self.tx_errors = self.tx_errors.saturating_add(1);
                    if sent_any {
                        self.abort_connection_on_partial_tx();
                    }
                    return false;
                }
            }
        }
        true
    }

    fn send_net_req_chunked(&mut self, hdr: &[u8; 4], arg: &[u8]) -> bool {
        if arg.len() <= NET_REQ_CHUNK_PAYLOAD_MAX {
            return self.send_frame(AvfChannel::NetReq, &[hdr, arg]);
        }
        let mut off = 0usize;
        while off < arg.len() {
            let end = (off + NET_REQ_CHUNK_PAYLOAD_MAX).min(arg.len());
            let flags = if end < arg.len() {
                AVF_FRAME_FLAG_MORE
            } else {
                0
            };
            if !self.send_frame_with_flags(AvfChannel::NetReq, flags, &[hdr, &arg[off..end]]) {
                if off > 0 {
                    self.abort_connection_on_partial_tx();
                }
                return false;
            }
            off = end;
        }
        true
    }

    fn abort_connection_on_partial_tx(&mut self) {
        if self.connected {
            let pcid = self.peer_cid;
            let pport = self.peer_port;
            self.connected = false;
            self.net_resp.reset();
            self.send_ctrl(pcid, pport, VsockOp::Rst, 0);
        }
    }

    fn flush_console_tx(&mut self) {
        if !self.connected || self.console_tx_len == 0 {
            return;
        }
        let mut copy = [0u8; CONSOLE_TX_CAP];
        let n = self.console_tx_len;
        copy[..n].copy_from_slice(&self.console_tx[..n]);
        if self.send_frame(AvfChannel::Console, &[&copy[..n]]) {
            self.console_bytes = self.console_bytes.saturating_add(n as u64);
            self.console_tx_len = 0;
        } else {
            self.tx_errors = self.tx_errors.saturating_add(1);
        }
    }

    fn send_telemetry_checked(&mut self, ticks: u64) {
        let telem = encode_telemetry_snapshot(self.metrics(ticks));
        if !self.send_frame(AvfChannel::Telemetry, &[&telem]) {
            self.tx_errors = self.tx_errors.saturating_add(1);
        }
    }

    fn present_rect_locked(&mut self, rx: usize, ry: usize, rw: usize, rh: usize) -> bool {
        let (fb_w, fb_h) = hid::active_avf_fb_dims();
        if !self.connected || rw == 0 || rh == 0 || rx >= fb_w || ry >= fb_h {
            return false;
        }
        let ticks = read_ticks_u64();
        let (cw, ch) = (rw.min(fb_w - rx), rh.min(fb_h - ry));
        // SAFETY: `fb_w * fb_h * 4 <= AVF_FB_MAX_BYTES` (`16 MiB` window at `AVF_FB_ADDR`).
        let fb = unsafe { core::slice::from_raw_parts(AVF_FB_ADDR as *const u32, fb_w * fb_h) };
        let mut enc = core::mem::take(&mut self.rle_scratch);
        if enc.capacity() < RLE_ENCODE_INIT_CAP {
            enc.reserve(RLE_ENCODE_INIT_CAP);
        }
        let (mut cur_y, end_y, mut ok) = (ry, ry + ch, true);
        let max_strip_payload = MAX_AVF_FRAME_BYTES - 16;
        while cur_y < end_y {
            let mut strip_h = DESKTOP_STRIP_ROWS.min(end_y - cur_y);
            let use_raw = loop {
                enc.clear();
                protocol::encode_rect_rle32(fb, fb_w, rx, cur_y, cw, strip_h, &mut enc);
                let raw_bytes = cw.saturating_mul(strip_h).saturating_mul(4);
                let best_len = enc.len().min(raw_bytes);
                if best_len <= max_strip_payload || strip_h == 1 {
                    break raw_bytes < enc.len();
                }
                strip_h = (strip_h / 2).max(1);
            };
            if use_raw {
                enc.clear();
                for row in 0..strip_h {
                    let row_start = (cur_y + row) * fb_w + rx;
                    for &px in &fb[row_start..row_start + cw] {
                        enc.extend_from_slice(&px.to_le_bytes());
                    }
                }
            }
            let rect_hdr = AvfFbRectHdr {
                x: rx as u16,
                y: cur_y as u16,
                width: cw as u16,
                height: strip_h as u16,
                fb_width: fb_w as u16,
                fb_height: fb_h as u16,
                encoding: if use_raw {
                    AVF_FB_ENC_RAW_BGRX
                } else {
                    AVF_FB_ENC_RLE32_BGRX
                },
                reserved: 0,
            }
            .to_le_bytes();
            if !self.send_frame(AvfChannel::FbRect, &[&rect_hdr, &enc]) {
                self.pending_full_fb = true;
                ok = false;
                break;
            }
            self.fb_bytes = self.fb_bytes.saturating_add(enc.len() as u64);
            cur_y += strip_h;
        }
        self.rle_scratch = enc;
        if !ok {
            return false;
        }
        self.frames_sent = self.frames_sent.saturating_add(1);
        self.last_desktop_tick = ticks;
        if self.frames_sent <= 4
            || ticks.saturating_sub(self.last_telemetry_tick) >= TELEMETRY_MIN_INTERVAL_TICKS
        {
            self.last_telemetry_tick = ticks;
            self.send_telemetry_checked(ticks);
        }
        true
    }

    fn present_desktop_locked(&mut self, force_full: bool) -> bool {
        let ticks = read_ticks_u64();
        let (fb_w, fb_h) = hid::active_avf_fb_dims();
        if !hid::is_servo_desktop_active() && fb_w == DESKTOP_W && fb_h == DESKTOP_H {
            let metrics = self.metrics(ticks);
            // SAFETY: `AVF_FB_ADDR` is the mapped `16 MiB` AVF framebuffer.
            let fb = unsafe {
                core::slice::from_raw_parts_mut(AVF_FB_ADDR as *mut u32, DESKTOP_W * DESKTOP_H)
            };
            if force_full || desktop::is_dirty() {
                desktop::render_desktop(fb, metrics);
            }
        }
        self.pending_full_fb = false;
        let ok = self.present_rect_locked(0, 0, fb_w, fb_h);
        if !ok && self.connected {
            self.pending_full_fb = true;
        }
        ok
    }
}

#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
impl BridgeState {
    fn drain_rx_queue(&mut self) {}

    fn flush_console_tx(&mut self) {}

    fn send_frame(&mut self, _channel: AvfChannel, _parts: &[&[u8]]) -> bool {
        if self.rx_drops == u64::MAX || self.tx_errors == u64::MAX {
            return false;
        }
        let snap = encode_telemetry_snapshot(self.metrics(0));
        !snap.is_empty() && false
    }

    fn send_net_req_chunked(&mut self, hdr: &[u8; 4], arg: &[u8]) -> bool {
        self.send_frame(AvfChannel::NetReq, &[hdr, arg])
    }

    fn present_desktop_locked(&mut self, _force_full: bool) -> bool {
        self.pending_full_fb = false;
        false
    }

    fn present_rect_locked(&mut self, _rx: usize, _ry: usize, _rw: usize, _rh: usize) -> bool {
        false
    }
}

static mut BRIDGE: BridgeState = BridgeState::new();

#[inline]
fn try_with_bridge<R>(f: impl FnOnce(&mut BridgeState) -> R) -> Option<R> {
    if VSOCK_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed) != Ok(false) {
        AVF_LOCK_DEFERRALS.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    // SAFETY: Serialized exclusively by `VSOCK_LOCK`.
    let out = f(unsafe { crate::static_mut(&raw mut BRIDGE) });
    VSOCK_LOCK.store(false, Ordering::Release);
    Some(out)
}

#[inline]
fn with_bridge<R>(f: impl FnOnce(&mut BridgeState) -> R) -> R {
    while VSOCK_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        != Ok(false)
    {
        core::hint::spin_loop();
    }
    // SAFETY: Serialized exclusively by `VSOCK_LOCK`.
    let out = f(unsafe { crate::static_mut(&raw mut BRIDGE) });
    VSOCK_LOCK.store(false, Ordering::Release);
    out
}

#[inline]
fn read_ticks_u64() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `CNTVCT_EL0`/`CNTFRQ_EL0` are readable on AArch64.
        unsafe { crate::interrupts_aarch64::read_monotonic_os_ticks().max(0) as u64 }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

// ─── Runtime Hooks & C FFI Exports ───────────────────────────────────────────

/// Records one outgoing serial byte into the desktop terminal pane and queues it for vsock TX.
#[cfg(target_arch = "aarch64")]
pub(crate) fn push_console_tx_byte(b: u8) {
    if !is_avf_platform() {
        return;
    }
    desktop::push_terminal_byte(b);
    if try_with_bridge(|st| {
        st.queue_console_tx(b);
        if st.connected && (b == NEWLINE_BYTE || st.console_tx_len >= CONSOLE_FLUSH_THRESHOLD) {
            st.flush_console_tx();
        }
    })
    .is_none()
    {
        desktop::mark_dirty();
    }
}

/// Returns `true` when at least one host input byte is ready in the console RX ring or UART0.
#[cfg(target_arch = "aarch64")]
pub(crate) fn has_console_rx() -> bool {
    if !is_avf_platform() {
        return false;
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    // SAFETY: Mapped UART0 alias LSR read.
    if unsafe { uart0_has_rx() } {
        return true;
    }
    with_bridge(|st| {
        st.drain_rx_queue();
        st.flush_console_tx();
        !st.console_rx.is_empty()
    })
}

/// Pops one host input byte from the console RX ring (falling back to 16550A UART0).
#[cfg(target_arch = "aarch64")]
pub(crate) fn pop_console_rx_byte() -> Option<u8> {
    if !is_avf_platform() {
        return None;
    }
    let from_vsock = with_bridge(|st| {
        st.drain_rx_queue();
        st.flush_console_tx();
        st.console_rx.pop()
    });
    if from_vsock.is_some() {
        return from_vsock;
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        // SAFETY: Mapped UART0 alias.
        unsafe { uart0_try_read_byte() }
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    {
        None
    }
}

/// Services incoming `virtio-vsock` RX packets, flushes pending console bytes, and refreshes the
/// Cobalt Desktop framebuffer whenever dirty or once per second.
pub(crate) fn poll_and_tick_desktop() {
    if !is_avf_platform() {
        return;
    }
    if try_with_bridge(|st| {
        if !st.initialized {
            return;
        }
        st.drain_rx_queue();
        st.flush_console_tx();
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        if st.connected {
            let now = read_ticks_u64();
            let elapsed = now.saturating_sub(st.last_desktop_tick);
            if hid::is_servo_desktop_active() {
                if st.pending_full_fb && !st.present_desktop_locked(true) {
                    st.tx_errors = st.tx_errors.saturating_add(1);
                } else if !st.pending_full_fb && elapsed >= DESKTOP_TICK_INTERVAL {
                    st.last_desktop_tick = now;
                    st.send_telemetry_checked(now);
                }
            } else {
                let tick_due = elapsed >= DESKTOP_TICK_INTERVAL;
                let dirty_due = (st.pending_full_fb || desktop::is_dirty())
                    && elapsed >= DESKTOP_MIN_FRAME_TICKS;
                if (st.frames_sent == 0 || dirty_due || tick_due)
                    && !st.present_desktop_locked(true)
                {
                    st.tx_errors = st.tx_errors.saturating_add(1);
                }
            }
        }
    })
    .is_none()
    {
        desktop::mark_dirty();
    }
}

/// Initializes the Android AVF `virtio-vsock` PCI transport and renders the initial desktop frame.
/// Returns `1` on success, `0` when not running under AVF or if the device is absent.
#[no_mangle]
pub extern "C" fn hr_avf_init() -> i64 {
    if !is_avf_platform() {
        return 0;
    }
    with_bridge(|st| {
        if st.initialized {
            return 1;
        }
        AVF_BOOT_TICKS_BASE.store(read_ticks_u64(), Ordering::Relaxed);
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            // SAFETY: Probing `crosvm` PCI CAM and mapping BARs at EL1.
            if let Some((hw, cid)) = unsafe { VsockPciHw::probe() } {
                st.hw = Some(hw);
                st.guest_cid = cid;
                st.initialized = true;
                AVF_GUEST_CID.store(cid, Ordering::Release);
                // SAFETY: Lock-free direct UART0 status print.
                unsafe {
                    log_diag(AvfDiagText::VsockReadyCid);
                    uart0_write_u64(cid);
                    log_diag(AvfDiagText::FieldPort);
                    uart0_write_u64(u64::from(AVF_BRIDGE_VSOCK_PORT));
                    log_diag(AvfDiagText::Crlf);
                }
                if !st.present_desktop_locked(true) {
                    st.pending_full_fb = true;
                }
                return 1;
            }
            // SAFETY: Lock-free diagnostic output.
            unsafe {
                log_diag(AvfDiagText::VsockProbeFailed);
            }
        }
        0
    })
}

/// Streams an incremental RLE32 dirty rectangle `(x, y, width, height)` over `virtio-vsock` when
/// executing on Android AVF, transitioning to `EL0t` Servo desktop ownership automatically.
pub(crate) fn flush_dirty_rect_if_active(x: u32, y: u32, width: u32, height: u32) {
    if !is_avf_platform() {
        return;
    }
    hid::set_servo_desktop_active(true);
    with_bridge(|st| {
        st.drain_rx_queue();
        st.flush_console_tx();
        if !st.present_rect_locked(x as usize, y as usize, width as usize, height as usize)
            && st.connected
        {
            st.pending_full_fb = true;
        }
    });
}
