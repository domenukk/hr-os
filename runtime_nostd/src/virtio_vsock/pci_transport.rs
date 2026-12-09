//! Bare-metal AArch64 OASIS VirtIO 1.2 `virtio-vsock` (`0x1AF4:0x1053`) PCI CAM transport and
//! direct `crosvm` 16550A UART0 (`VA 0x3FFE_03F8`) accessors.

use core::sync::atomic::{fence, Ordering};

use libhr_common::gpu::{
    PCI_CMD_BUS_MASTER, PCI_CMD_MEMORY_SPACE, PCI_REG_BAR0, PCI_REG_CAP_PTR,
    PCI_REG_COMMAND_STATUS, PCI_REG_HEADER_TYPE, PCI_REG_VENDOR_DEVICE, PCI_STATUS_CAP_LIST,
    VIRTIO_F_VERSION_1_HI, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_ID_VENDOR, VIRTIO_PCI_CAP_ISR_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
    VIRTIO_PCI_VENDOR_ID, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};

use super::protocol::{
    VirtioVsockEvent, VirtioVsockHdr, VIRTIO_PCI_DEVICE_ID_VSOCK, VIRTIO_VSOCK_QUEUE_EVENT,
    VIRTIO_VSOCK_QUEUE_RX, VIRTIO_VSOCK_QUEUE_TX,
};

/// EL1-only Device-nGnRnE alias of PA `0x0000_0000` created in `boot/boot_avf_aarch64.s`.
pub(crate) const CROSVM_UART0_THR_VA: usize = 0x3FFE_03F8;
pub(crate) const CROSVM_UART0_LSR_VA: usize = 0x3FFE_03FD;
pub(crate) const UART0_LSR_DR: u8 = 0x01;
const UART0_LSR_THRE: u8 = 0x20;
const UART0_TX_SPIN_LIMIT: u32 = 100_000;

const PCI_MAX_DEV: u8 = 32;
const PCI_MAX_FUNC: u8 = 8;
const PCI_MAX_CAPS: usize = 48;

const COMMON_DEV_FEAT_SEL: u64 = 0x00;
const COMMON_DEV_FEAT: u64 = 0x04;
const COMMON_DRV_FEAT_SEL: u64 = 0x08;
const COMMON_DRV_FEAT: u64 = 0x0C;
const COMMON_NUM_QUEUES: u64 = 0x12;
const COMMON_DEV_STATUS: u64 = 0x14;
const COMMON_QUEUE_SELECT: u64 = 0x16;
const COMMON_QUEUE_SIZE: u64 = 0x18;
const COMMON_QUEUE_ENABLE: u64 = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: u64 = 0x1E;
const COMMON_QUEUE_DESC_LO: u64 = 0x20;
const COMMON_QUEUE_DESC_HI: u64 = 0x24;
const COMMON_QUEUE_AVAIL_LO: u64 = 0x28;
const COMMON_QUEUE_AVAIL_HI: u64 = 0x2C;
const COMMON_QUEUE_USED_LO: u64 = 0x30;
const COMMON_QUEUE_USED_HI: u64 = 0x34;

const VIRTQ_RING_SIZE: usize = 64;
const RX_SLOTS: usize = 16;
const EVT_SLOTS: usize = 4;
pub(crate) const VSOCK_CHUNK_BYTES: usize = 16 * 1024;
const TX_POLL_SPINS: u32 = 200_000_000;

#[inline]
pub(crate) unsafe fn uart0_write_byte(c: u8) {
    let lsr = CROSVM_UART0_LSR_VA as *const u8;
    let thr = CROSVM_UART0_THR_VA as *mut u8;
    for _ in 0..UART0_TX_SPIN_LIMIT {
        if (core::ptr::read_volatile(lsr) & UART0_LSR_THRE) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    core::ptr::write_volatile(thr, c);
}

#[inline]
pub(crate) unsafe fn uart0_has_rx() -> bool {
    (core::ptr::read_volatile(CROSVM_UART0_LSR_VA as *const u8) & UART0_LSR_DR) != 0
}

#[inline]
pub(crate) unsafe fn uart0_try_read_byte() -> Option<u8> {
    if uart0_has_rx() {
        Some(core::ptr::read_volatile(CROSVM_UART0_THR_VA as *const u8))
    } else {
        None
    }
}

pub(crate) unsafe fn uart0_write_str(s: &str) {
    for &b in s.as_bytes() {
        uart0_write_byte(b);
    }
}

pub(crate) unsafe fn uart0_write_u64(mut val: u64) {
    let mut buf = [0u8; 20];
    let mut i = 0usize;
    if val == 0 {
        uart0_write_byte(b'0');
        return;
    }
    while val > 0 {
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        uart0_write_byte(buf[i]);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(4096))]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; VIRTQ_RING_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C, align(4096))]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; VIRTQ_RING_SIZE],
    avail_event: u16,
}

#[repr(C, align(4096))]
struct VirtqDescTable([VirtqDesc; VIRTQ_RING_SIZE]);

#[repr(C, align(4096))]
struct RxPayloads([[u8; VSOCK_CHUNK_BYTES]; RX_SLOTS]);

#[repr(C, align(4096))]
struct TxPayloadBuf([u8; VSOCK_CHUNK_BYTES]);

const EMPTY_DESC: VirtqDesc = VirtqDesc {
    addr: 0,
    len: 0,
    flags: 0,
    next: 0,
};
const EMPTY_USED: VirtqUsedElem = VirtqUsedElem { id: 0, len: 0 };
const EMPTY_VSOCK_HDR: VirtioVsockHdr = VirtioVsockHdr {
    src_cid: 0,
    dst_cid: 0,
    src_port: 0,
    dst_port: 0,
    len: 0,
    sock_type: 0,
    op: 0,
    flags: 0,
    buf_alloc: 0,
    fwd_cnt: 0,
};

static mut RX_DESC: VirtqDescTable = VirtqDescTable([EMPTY_DESC; VIRTQ_RING_SIZE]);
static mut RX_AVAIL: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; VIRTQ_RING_SIZE],
    used_event: 0,
};
static mut RX_USED: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [EMPTY_USED; VIRTQ_RING_SIZE],
    avail_event: 0,
};

static mut TX_DESC: VirtqDescTable = VirtqDescTable([EMPTY_DESC; VIRTQ_RING_SIZE]);
static mut TX_AVAIL: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; VIRTQ_RING_SIZE],
    used_event: 0,
};
static mut TX_USED: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [EMPTY_USED; VIRTQ_RING_SIZE],
    avail_event: 0,
};

static mut EVT_DESC: VirtqDescTable = VirtqDescTable([EMPTY_DESC; VIRTQ_RING_SIZE]);
static mut EVT_AVAIL: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; VIRTQ_RING_SIZE],
    used_event: 0,
};
static mut EVT_USED: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [EMPTY_USED; VIRTQ_RING_SIZE],
    avail_event: 0,
};

static mut RX_HDRS: [VirtioVsockHdr; RX_SLOTS] = [EMPTY_VSOCK_HDR; RX_SLOTS];
static mut RX_BUFS: RxPayloads = RxPayloads([[0u8; VSOCK_CHUNK_BYTES]; RX_SLOTS]);
static mut TX_HDR: VirtioVsockHdr = EMPTY_VSOCK_HDR;
static mut TX_BUF: TxPayloadBuf = TxPayloadBuf([0u8; VSOCK_CHUNK_BYTES]);
static mut EVT_BUFS: [VirtioVsockEvent; EVT_SLOTS] = [VirtioVsockEvent { id: 0 }; EVT_SLOTS];

struct QueueState {
    size: u16,
    last_used: u16,
    notify_va: u64,
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *const VirtqUsed,
}

pub(crate) struct VsockPciHw {
    rxq: QueueState,
    txq: QueueState,
    evtq: QueueState,
    rx_slots: usize,
    evt_slots: usize,
}

#[derive(Default)]
struct VsockCaps {
    common_base: u64,
    common_len: u64,
    notify_base: u64,
    notify_len: u64,
    notify_off_mult: u32,
    isr_base: u64,
    isr_len: u64,
    device_base: u64,
    device_len: u64,
}

#[inline]
unsafe fn cam_read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let addr = super::fdt_pci::avf_pci_cfg_addr(bus, dev, func, offset);
    core::ptr::read_volatile(addr as *const u32)
}

#[inline]
unsafe fn cam_write_u32(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    let addr = super::fdt_pci::avf_pci_cfg_addr(bus, dev, func, offset);
    core::ptr::write_volatile(addr as *mut u32, val);
}

#[inline]
unsafe fn cam_read_u8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let shift = u32::from(offset & 3) * 8;
    ((cam_read_u32(bus, dev, func, offset) >> shift) & 0xFF) as u8
}

unsafe fn cam_read_bar_base(bus: u8, dev: u8, func: u8, bar: u8) -> Option<u64> {
    if bar >= 6 {
        return None;
    }
    let reg = PCI_REG_BAR0 + bar * 4;
    let lo = cam_read_u32(bus, dev, func, reg);
    if (lo & 0x1) != 0 {
        return None;
    }
    let mem_type = (lo >> 1) & 0x3;
    let base_lo = u64::from(lo & !0x0Fu32);
    if mem_type == 0x2 {
        if bar >= 5 {
            return None;
        }
        let hi = cam_read_u32(bus, dev, func, reg + 4);
        let full = (u64::from(hi) << 32) | base_lo;
        (full != 0).then_some(full)
    } else {
        (base_lo != 0).then_some(base_lo)
    }
}

unsafe fn find_vsock_bdf() -> Option<(u8, u8, u8)> {
    for dev in 0..PCI_MAX_DEV {
        let vd0 = cam_read_u32(0, dev, 0, PCI_REG_VENDOR_DEVICE);
        if (vd0 & 0xFFFF) as u16 == 0xFFFF {
            continue;
        }
        let hdr_type = cam_read_u8(0, dev, 0, PCI_REG_HEADER_TYPE + 2);
        let max_func = if (hdr_type & 0x80) != 0 {
            PCI_MAX_FUNC
        } else {
            1
        };
        for func in 0..max_func {
            let vd = cam_read_u32(0, dev, func, PCI_REG_VENDOR_DEVICE);
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == VIRTIO_PCI_VENDOR_ID && device == VIRTIO_PCI_DEVICE_ID_VSOCK {
                return Some((0, dev, func));
            }
        }
    }
    None
}

unsafe fn parse_vsock_caps(bus: u8, dev: u8, func: u8) -> Option<VsockCaps> {
    let status = (cam_read_u32(bus, dev, func, PCI_REG_COMMAND_STATUS) >> 16) as u16;
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return None;
    }
    let mut caps = VsockCaps::default();
    let mut cap_ptr = cam_read_u8(bus, dev, func, PCI_REG_CAP_PTR) & 0xFC;
    for _ in 0..PCI_MAX_CAPS {
        if cap_ptr < 0x40 {
            break;
        }
        let cap_id = cam_read_u8(bus, dev, func, cap_ptr);
        let next_ptr = cam_read_u8(bus, dev, func, cap_ptr + 1) & 0xFC;
        if cap_id == VIRTIO_PCI_CAP_ID_VENDOR {
            let cap_base = u16::from(cap_ptr);
            let cap_len = cam_read_u8(bus, dev, func, cap_ptr + 2);
            if cap_len >= 16 && cap_base + 16 <= 256 {
                let cfg_type = cam_read_u8(bus, dev, func, cap_ptr + 3);
                let bar = cam_read_u8(bus, dev, func, cap_ptr + 4);
                let off_lo = cam_read_u32(bus, dev, func, cap_ptr + 8);
                let len_lo = cam_read_u32(bus, dev, func, cap_ptr + 12);
                if let Some(bar_base) = cam_read_bar_base(bus, dev, func, bar) {
                    if let Some(addr) = bar_base.checked_add(u64::from(off_lo)) {
                        let span = u64::from(len_lo).max(4096);
                        match cfg_type {
                            VIRTIO_PCI_CAP_COMMON_CFG if caps.common_base == 0 => {
                                caps.common_base = addr;
                                caps.common_len = span;
                            }
                            VIRTIO_PCI_CAP_NOTIFY_CFG
                                if caps.notify_base == 0
                                    && cap_len >= 20
                                    && cap_base + 20 <= 256 =>
                            {
                                caps.notify_base = addr;
                                caps.notify_len = span;
                                caps.notify_off_mult = cam_read_u32(bus, dev, func, cap_ptr + 16);
                            }
                            VIRTIO_PCI_CAP_ISR_CFG if caps.isr_base == 0 => {
                                caps.isr_base = addr;
                                caps.isr_len = span;
                            }
                            VIRTIO_PCI_CAP_DEVICE_CFG if caps.device_base == 0 => {
                                caps.device_base = addr;
                                caps.device_len = span;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if next_ptr == 0 || next_ptr == cap_ptr {
            break;
        }
        cap_ptr = next_ptr;
    }
    if caps.common_base == 0 || caps.notify_base == 0 || caps.device_base == 0 {
        return None;
    }
    Some(caps)
}

#[inline]
unsafe fn mmio_w64_split(lo: u64, hi: u64, val: u64) {
    core::ptr::write_volatile(lo as *mut u32, (val & 0xFFFF_FFFF) as u32);
    core::ptr::write_volatile(hi as *mut u32, (val >> 32) as u32);
}

unsafe fn init_queue(
    common: u64,
    notify_base: u64,
    notify_off_mult: u32,
    qidx: u16,
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *mut VirtqUsed,
) -> Option<QueueState> {
    core::ptr::write_volatile((common + COMMON_QUEUE_SELECT) as *mut u16, qidx);
    let max_sz = core::ptr::read_volatile((common + COMMON_QUEUE_SIZE) as *const u16);
    if max_sz < 4 {
        return None;
    }
    let qsize = max_sz.min(VIRTQ_RING_SIZE as u16);
    if !qsize.is_power_of_two() {
        return None;
    }
    for i in 0..VIRTQ_RING_SIZE {
        core::ptr::write_volatile(desc.add(i), EMPTY_DESC);
        core::ptr::write_volatile(&raw mut (*avail).ring[i], 0);
        core::ptr::write_volatile(&raw mut (*used).ring[i], EMPTY_USED);
    }
    core::ptr::write_volatile(&raw mut (*avail).flags, 0);
    core::ptr::write_volatile(&raw mut (*avail).idx, 0);
    core::ptr::write_volatile(&raw mut (*avail).used_event, 0);
    core::ptr::write_volatile(&raw mut (*used).flags, 0);
    core::ptr::write_volatile(&raw mut (*used).idx, 0);
    core::ptr::write_volatile(&raw mut (*used).avail_event, 0);

    core::ptr::write_volatile((common + COMMON_QUEUE_SIZE) as *mut u16, qsize);
    mmio_w64_split(
        common + COMMON_QUEUE_DESC_LO,
        common + COMMON_QUEUE_DESC_HI,
        desc as usize as u64,
    );
    mmio_w64_split(
        common + COMMON_QUEUE_AVAIL_LO,
        common + COMMON_QUEUE_AVAIL_HI,
        avail as usize as u64,
    );
    mmio_w64_split(
        common + COMMON_QUEUE_USED_LO,
        common + COMMON_QUEUE_USED_HI,
        used as usize as u64,
    );
    let notify_off = core::ptr::read_volatile((common + COMMON_QUEUE_NOTIFY_OFF) as *const u16);
    let notify_pa = notify_base.checked_add(u64::from(notify_off) * u64::from(notify_off_mult))?;
    let notify_va = crate::paging::mmio_dma::map_kernel_mmio_range(notify_pa, 4096)?;
    fence(Ordering::SeqCst);
    core::ptr::write_volatile((common + COMMON_QUEUE_ENABLE) as *mut u16, 1);

    Some(QueueState {
        size: qsize,
        last_used: 0,
        notify_va,
        desc,
        avail,
        used: used as *const VirtqUsed,
    })
}

unsafe fn post_rx_slot(rxq: &mut QueueState, slot: usize) {
    let head = (slot * 2) as u16;
    let next = head + 1;
    let hdr_pa = (&raw mut RX_HDRS[slot]) as usize as u64;
    let buf_pa = (&raw mut RX_BUFS.0[slot]) as usize as u64;
    core::ptr::write_volatile(
        rxq.desc.add(usize::from(head)),
        VirtqDesc {
            addr: hdr_pa,
            len: core::mem::size_of::<VirtioVsockHdr>() as u32,
            flags: VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            next,
        },
    );
    core::ptr::write_volatile(
        rxq.desc.add(usize::from(next)),
        VirtqDesc {
            addr: buf_pa,
            len: VSOCK_CHUNK_BYTES as u32,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        },
    );
    let avail_idx = core::ptr::read_volatile(&raw const (*rxq.avail).idx);
    let ring_pos = usize::from(avail_idx & (rxq.size - 1));
    core::ptr::write_volatile(&raw mut (*rxq.avail).ring[ring_pos], head);
    fence(Ordering::Release);
    core::ptr::write_volatile(&raw mut (*rxq.avail).idx, avail_idx.wrapping_add(1));
}

unsafe fn post_evt_slot(evtq: &mut QueueState, slot: usize) {
    let head = slot as u16;
    let evt_pa = (&raw mut EVT_BUFS[slot]) as usize as u64;
    core::ptr::write_volatile(
        evtq.desc.add(usize::from(head)),
        VirtqDesc {
            addr: evt_pa,
            len: core::mem::size_of::<VirtioVsockEvent>() as u32,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        },
    );
    let avail_idx = core::ptr::read_volatile(&raw const (*evtq.avail).idx);
    let ring_pos = usize::from(avail_idx & (evtq.size - 1));
    core::ptr::write_volatile(&raw mut (*evtq.avail).ring[ring_pos], head);
    fence(Ordering::Release);
    core::ptr::write_volatile(&raw mut (*evtq.avail).idx, avail_idx.wrapping_add(1));
}

const LOG_TXQ_DBG_AVAIL: &str = "[HROS-AVF] txq_dbg avail=";
const LOG_TXQ_DBG_USED: &str = " used=";
const LOG_TXQ_DBG_LAST: &str = " last=";
const LOG_TXQ_DBG_RX_A: &str = " rx_a=";
const LOG_TXQ_DBG_RX_U: &str = " rx_u=";
const LOG_TXQ_DBG_RX_L: &str = " rx_l=";
const LOG_CRLF: &str = "\r\n";
const TX_REKICK_SPIN_EARLY: u32 = 2_000_000;
const TX_REKICK_SPIN_LATE: u32 = 20_000_000;

impl VsockPciHw {
    pub(crate) unsafe fn probe() -> Option<(Self, u64)> {
        let (bus, dev, func) = find_vsock_bdf()?;
        let cmd_status = cam_read_u32(bus, dev, func, PCI_REG_COMMAND_STATUS);
        let cmd = (cmd_status & 0xFFFF) as u16 | PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER;
        cam_write_u32(
            bus,
            dev,
            func,
            PCI_REG_COMMAND_STATUS,
            (cmd_status & 0xFFFF_0000) | u32::from(cmd),
        );
        let caps = parse_vsock_caps(bus, dev, func)?;
        let common =
            crate::paging::mmio_dma::map_kernel_mmio_range(caps.common_base, caps.common_len)?;
        let notify_mapped =
            crate::paging::mmio_dma::map_kernel_mmio_range(caps.notify_base, caps.notify_len)?;
        if notify_mapped == 0 {
            return None;
        }
        let dev_va =
            crate::paging::mmio_dma::map_kernel_mmio_range(caps.device_base, caps.device_len)?;
        if caps.isr_base != 0
            && crate::paging::mmio_dma::map_kernel_mmio_range(caps.isr_base, caps.isr_len) == None
        {
            return None;
        }

        let status_ptr = (common + COMMON_DEV_STATUS) as *mut u8;
        core::ptr::write_volatile(status_ptr, 0);
        for _ in 0..1_000_000u32 {
            if core::ptr::read_volatile(status_ptr) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        let mut status = VIRTIO_STATUS_ACKNOWLEDGE;
        core::ptr::write_volatile(status_ptr, status);
        status |= VIRTIO_STATUS_DRIVER;
        core::ptr::write_volatile(status_ptr, status);

        core::ptr::write_volatile((common + COMMON_DEV_FEAT_SEL) as *mut u32, 1);
        let feat_hi = core::ptr::read_volatile((common + COMMON_DEV_FEAT) as *const u32);
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            core::ptr::write_volatile(status_ptr, status | VIRTIO_STATUS_FAILED);
            return None;
        }

        core::ptr::write_volatile((common + COMMON_DRV_FEAT_SEL) as *mut u32, 0);
        core::ptr::write_volatile((common + COMMON_DRV_FEAT) as *mut u32, 0);
        core::ptr::write_volatile((common + COMMON_DRV_FEAT_SEL) as *mut u32, 1);
        core::ptr::write_volatile(
            (common + COMMON_DRV_FEAT) as *mut u32,
            VIRTIO_F_VERSION_1_HI,
        );

        status |= VIRTIO_STATUS_FEATURES_OK;
        core::ptr::write_volatile(status_ptr, status);
        if (core::ptr::read_volatile(status_ptr) & VIRTIO_STATUS_FEATURES_OK) == 0 {
            core::ptr::write_volatile(status_ptr, status | VIRTIO_STATUS_FAILED);
            return None;
        }

        if core::ptr::read_volatile((common + COMMON_NUM_QUEUES) as *const u16) < 3 {
            core::ptr::write_volatile(status_ptr, status | VIRTIO_STATUS_FAILED);
            return None;
        }

        let mut rxq = init_queue(
            common,
            caps.notify_base,
            caps.notify_off_mult,
            VIRTIO_VSOCK_QUEUE_RX,
            (&raw mut RX_DESC.0).cast::<VirtqDesc>(),
            &raw mut RX_AVAIL,
            &raw mut RX_USED,
        )?;
        let txq = init_queue(
            common,
            caps.notify_base,
            caps.notify_off_mult,
            VIRTIO_VSOCK_QUEUE_TX,
            (&raw mut TX_DESC.0).cast::<VirtqDesc>(),
            &raw mut TX_AVAIL,
            &raw mut TX_USED,
        )?;
        let mut evtq = init_queue(
            common,
            caps.notify_base,
            caps.notify_off_mult,
            VIRTIO_VSOCK_QUEUE_EVENT,
            (&raw mut EVT_DESC.0).cast::<VirtqDesc>(),
            &raw mut EVT_AVAIL,
            &raw mut EVT_USED,
        )?;

        let rx_slots = (usize::from(rxq.size) / 2).min(RX_SLOTS);
        for slot in 0..rx_slots {
            post_rx_slot(&mut rxq, slot);
        }
        let evt_slots = usize::from(evtq.size).min(EVT_SLOTS);
        for slot in 0..evt_slots {
            post_evt_slot(&mut evtq, slot);
        }

        status |= VIRTIO_STATUS_DRIVER_OK;
        fence(Ordering::SeqCst);
        core::ptr::write_volatile(status_ptr, status);
        fence(Ordering::SeqCst);

        core::ptr::write_volatile(rxq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_RX);
        core::ptr::write_volatile(evtq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_EVENT);

        let cid_lo = core::ptr::read_volatile(dev_va as *const u32);
        let cid_hi = core::ptr::read_volatile((dev_va + 4) as *const u32);
        let guest_cid = u64::from(cid_lo) | (u64::from(cid_hi) << 32);

        Some((
            Self {
                rxq,
                txq,
                evtq,
                rx_slots,
                evt_slots,
            },
            guest_cid,
        ))
    }

    pub(crate) unsafe fn pop_rx(
        &mut self,
        out_buf: &mut [u8; VSOCK_CHUNK_BYTES],
    ) -> Option<(VirtioVsockHdr, usize)> {
        let used_idx = core::ptr::read_volatile(&raw const (*self.rxq.used).idx);
        if used_idx == self.rxq.last_used {
            return None;
        }
        fence(Ordering::Acquire);
        let ring_pos = usize::from(self.rxq.last_used & (self.rxq.size - 1));
        let elem = core::ptr::read_volatile(&raw const (*self.rxq.used).ring[ring_pos]);
        self.rxq.last_used = self.rxq.last_used.wrapping_add(1);

        let slot = (elem.id as usize) / 2;
        if slot >= self.rx_slots {
            return None;
        }
        let hdr = core::ptr::read_volatile(&raw const RX_HDRS[slot]);
        let len = (hdr.len as usize).min(VSOCK_CHUNK_BYTES);
        if len > 0 {
            out_buf[..len].copy_from_slice(&(&(*(&raw const RX_BUFS.0)))[slot][..len]);
        }
        post_rx_slot(&mut self.rxq, slot);
        Some((hdr, len))
    }

    pub(crate) unsafe fn notify_rx(&mut self) {
        fence(Ordering::SeqCst);
        core::ptr::write_volatile(self.rxq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_RX);
    }

    pub(crate) unsafe fn drain_events(&mut self) {
        let mut reposted = false;
        loop {
            let used_idx = core::ptr::read_volatile(&raw const (*self.evtq.used).idx);
            if used_idx == self.evtq.last_used {
                break;
            }
            fence(Ordering::Acquire);
            let ring_pos = usize::from(self.evtq.last_used & (self.evtq.size - 1));
            let elem = core::ptr::read_volatile(&raw const (*self.evtq.used).ring[ring_pos]);
            self.evtq.last_used = self.evtq.last_used.wrapping_add(1);
            let slot = elem.id as usize;
            if slot < self.evt_slots {
                post_evt_slot(&mut self.evtq, slot);
                reposted = true;
            }
        }
        if reposted {
            fence(Ordering::SeqCst);
            core::ptr::write_volatile(self.evtq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_EVENT);
        }
    }

    pub(crate) unsafe fn send_packet(&mut self, hdr: VirtioVsockHdr, payload: &[u8]) -> bool {
        let plen = payload.len().min(VSOCK_CHUNK_BYTES);
        core::ptr::write_volatile(&raw mut TX_HDR, hdr);
        if plen > 0 {
            (&mut (*(&raw mut TX_BUF.0)))[..plen].copy_from_slice(&payload[..plen]);
        }
        let mask = self.txq.size - 1;
        let head = 0u16;
        let hdr_pa = (&raw const TX_HDR) as usize as u64;
        if plen == 0 {
            core::ptr::write_volatile(
                self.txq.desc.add(0),
                VirtqDesc {
                    addr: hdr_pa,
                    len: core::mem::size_of::<VirtioVsockHdr>() as u32,
                    flags: 0,
                    next: 0,
                },
            );
        } else {
            let next = 1u16;
            let buf_pa = (&raw const TX_BUF.0) as usize as u64;
            core::ptr::write_volatile(
                self.txq.desc.add(0),
                VirtqDesc {
                    addr: hdr_pa,
                    len: core::mem::size_of::<VirtioVsockHdr>() as u32,
                    flags: VIRTQ_DESC_F_NEXT,
                    next,
                },
            );
            core::ptr::write_volatile(
                self.txq.desc.add(1),
                VirtqDesc {
                    addr: buf_pa,
                    len: plen as u32,
                    flags: 0,
                    next: 0,
                },
            );
        }

        let avail_idx = core::ptr::read_volatile(&raw const (*self.txq.avail).idx);
        let slot = usize::from(avail_idx & mask);
        core::ptr::write_volatile(&raw mut (*self.txq.avail).ring[slot], head);
        fence(Ordering::Release);
        core::ptr::write_volatile(&raw mut (*self.txq.avail).idx, avail_idx.wrapping_add(1));
        fence(Ordering::SeqCst);
        core::ptr::write_volatile(self.txq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_TX);

        for spin in 0..TX_POLL_SPINS {
            let used_idx = core::ptr::read_volatile(&raw const (*self.txq.used).idx);
            if used_idx != self.txq.last_used {
                fence(Ordering::Acquire);
                self.txq.last_used = self.txq.last_used.wrapping_add(1);
                return true;
            }
            if spin == TX_REKICK_SPIN_EARLY || spin == TX_REKICK_SPIN_LATE {
                // Re-kick rxq & txq in case vhost-vsock paused TX waiting on reply processing.
                core::ptr::write_volatile(self.rxq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_RX);
                core::ptr::write_volatile(self.txq.notify_va as *mut u16, VIRTIO_VSOCK_QUEUE_TX);
            }
            core::hint::spin_loop();
        }
        let u = core::ptr::read_volatile(&raw const (*self.txq.used).idx);
        let ru = core::ptr::read_volatile(&raw const (*self.rxq.used).idx);
        let ra = core::ptr::read_volatile(&raw const (*self.rxq.avail).idx);
        uart0_write_str(LOG_TXQ_DBG_AVAIL);
        uart0_write_u64(u64::from(avail_idx.wrapping_add(1)));
        uart0_write_str(LOG_TXQ_DBG_USED);
        uart0_write_u64(u64::from(u));
        uart0_write_str(LOG_TXQ_DBG_LAST);
        uart0_write_u64(u64::from(self.txq.last_used));
        uart0_write_str(LOG_TXQ_DBG_RX_A);
        uart0_write_u64(u64::from(ra));
        uart0_write_str(LOG_TXQ_DBG_RX_U);
        uart0_write_u64(u64::from(ru));
        uart0_write_str(LOG_TXQ_DBG_RX_L);
        uart0_write_u64(u64::from(self.rxq.last_used));
        uart0_write_str(LOG_CRLF);
        false
    }
}
