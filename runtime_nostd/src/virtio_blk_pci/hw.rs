//! Hardware VirtIO 1.2 PCI `virtio-blk` transport, BAR aperture probe, and DMA ring ops.

use super::*;

const PCI_MAX_DEV: u8 = 32;
const PCI_MAX_FUNC: u8 = 8;
const PCI_MAX_CAPS: usize = 48;
#[cfg(target_arch = "x86_64")]
const PCI_ADDR_PORT: i64 = 0x0CF8;
#[cfg(target_arch = "x86_64")]
const PCI_DATA_PORT: i64 = 0x0CFC;
#[cfg(target_arch = "aarch64")]
const QEMU_VIRT_ECAM_BASE: u64 = 0x3F00_0000;

const COMMON_DEV_FEAT_SEL: u64 = 0x00;
const COMMON_DEV_FEAT: u64 = 0x04;
const COMMON_DRV_FEAT_SEL: u64 = 0x08;
const COMMON_DRV_FEAT: u64 = 0x0C;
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

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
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
struct DmaBounceBuf([u8; READAHEAD_BYTES]);

const EMPTY_DESC: VirtqDesc = VirtqDesc {
    addr: 0,
    len: 0,
    flags: 0,
    next: 0,
};
const EMPTY_USED: VirtqUsedElem = VirtqUsedElem { id: 0, len: 0 };

static mut BLK_DESC: VirtqDescTable = VirtqDescTable([EMPTY_DESC; VIRTQ_RING_SIZE]);
static mut BLK_AVAIL: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; VIRTQ_RING_SIZE],
    used_event: 0,
};
static mut BLK_USED: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [EMPTY_USED; VIRTQ_RING_SIZE],
    avail_event: 0,
};
static mut REQ_HDR: VirtioBlkReqHdr = VirtioBlkReqHdr {
    req_type: 0,
    reserved: 0,
    sector: 0,
};
static mut REQ_STATUS: u8 = 0xFF;
static mut DMA_BUF: DmaBounceBuf = DmaBounceBuf([0u8; READAHEAD_BYTES]);

#[derive(Clone, Copy)]
pub(super) struct VirtioBlkPhysCaps {
    pub(super) common_pa: u64,
    pub(super) common_len: u64,
    pub(super) notify_pa: u64,
    pub(super) notify_len: u64,
    pub(super) notify_mult: u32,
    pub(super) isr_pa: u64,
    pub(super) isr_len: u64,
    pub(super) dev_pa: u64,
    pub(super) dev_len: u64,
    pub(super) capacity_sectors: u64,
}

pub(super) struct BlkPciHw {
    qsize: u16,
    last_used: u16,
    pub(super) common_va: u64,
    notify_va: u64,
    pub(super) capacity_sectors: u64,
    pub(super) phys: VirtioBlkPhysCaps,
}

pub(super) unsafe fn reset_common_va(common_va: u64) {
    let status_ptr = (common_va + COMMON_DEV_STATUS) as *mut u8;
    core::ptr::write_volatile(status_ptr, 0);
    for _ in 0..1_000_000u32 {
        if core::ptr::read_volatile(status_ptr) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

pub(super) unsafe fn reset_device(hw: &BlkPciHw) {
    reset_common_va(hw.common_va);
}

#[inline]
unsafe fn pci_read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let aligned = offset & 0xFC;
    #[cfg(target_arch = "x86_64")]
    {
        let addr: u32 = 0x8000_0000
            | (u32::from(bus) << 16)
            | (u32::from(dev) << 11)
            | (u32::from(func) << 8)
            | u32::from(aligned);
        crate::hw_io::hr_io_write_u32(PCI_ADDR_PORT, i64::from(addr));
        crate::hw_io::hr_io_read_u32(PCI_DATA_PORT) as u32
    }
    #[cfg(target_arch = "aarch64")]
    {
        let addr = if crate::virtio_vsock::is_avf_platform() {
            crate::virtio_vsock::fdt_pci::avf_pci_cfg_addr(bus, dev, func, aligned)
        } else {
            QEMU_VIRT_ECAM_BASE
                | (u64::from(bus) << 20)
                | (u64::from(dev) << 15)
                | (u64::from(func) << 12)
                | u64::from(aligned)
        };
        core::ptr::read_volatile(addr as *const u32)
    }
}

#[inline]
unsafe fn pci_write_u32(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    let aligned = offset & 0xFC;
    #[cfg(target_arch = "x86_64")]
    {
        let addr: u32 = 0x8000_0000
            | (u32::from(bus) << 16)
            | (u32::from(dev) << 11)
            | (u32::from(func) << 8)
            | u32::from(aligned);
        crate::hw_io::hr_io_write_u32(PCI_ADDR_PORT, i64::from(addr));
        crate::hw_io::hr_io_write_u32(PCI_DATA_PORT, i64::from(val));
    }
    #[cfg(target_arch = "aarch64")]
    {
        let addr = if crate::virtio_vsock::is_avf_platform() {
            crate::virtio_vsock::fdt_pci::avf_pci_cfg_addr(bus, dev, func, aligned)
        } else {
            QEMU_VIRT_ECAM_BASE
                | (u64::from(bus) << 20)
                | (u64::from(dev) << 15)
                | (u64::from(func) << 12)
                | u64::from(aligned)
        };
        core::ptr::write_volatile(addr as *mut u32, val);
    }
}

#[inline]
unsafe fn pci_read_u8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let shift = u32::from(offset & 3) * 8;
    ((pci_read_u32(bus, dev, func, offset) >> shift) & 0xFF) as u8
}

unsafe fn pci_read_bar_range(bus: u8, dev: u8, func: u8, bar: u8) -> Option<(u64, u64)> {
    if bar >= 6 {
        return None;
    }
    let reg = PCI_REG_BAR0 + bar * 4;
    let orig_cmd = pci_read_u32(bus, dev, func, PCI_REG_COMMAND_STATUS);
    let lo = pci_read_u32(bus, dev, func, reg);
    if (lo & 0x1) != 0 {
        return None;
    }
    let is_64 = ((lo >> 1) & 0x3) == 0x2;
    if is_64 && bar >= 5 {
        return None;
    }
    let hi = if is_64 {
        pci_read_u32(bus, dev, func, reg + 4)
    } else {
        0
    };
    let base = if is_64 {
        (u64::from(hi) << 32) | u64::from(lo & !0x0Fu32)
    } else {
        u64::from(lo & !0x0Fu32)
    };
    if base == 0 {
        return None;
    }
    // Disable Memory/IO decode while probing BAR aperture size mask per PCIe spec §7.5.1.2.1.
    pci_write_u32(
        bus,
        dev,
        func,
        PCI_REG_COMMAND_STATUS,
        orig_cmd & !u32::from(PCI_CMD_MEMORY_SPACE | 0x1),
    );
    pci_write_u32(bus, dev, func, reg, u32::MAX);
    let mask_lo = pci_read_u32(bus, dev, func, reg) & !0x0Fu32;
    let size = if is_64 {
        pci_write_u32(bus, dev, func, reg + 4, u32::MAX);
        let mask_hi = pci_read_u32(bus, dev, func, reg + 4);
        pci_write_u32(bus, dev, func, reg, lo);
        pci_write_u32(bus, dev, func, reg + 4, hi);
        let mask = (u64::from(mask_hi) << 32) | u64::from(mask_lo);
        (!mask).wrapping_add(1)
    } else {
        pci_write_u32(bus, dev, func, reg, lo);
        u64::from((!mask_lo).wrapping_add(1))
    };
    pci_write_u32(bus, dev, func, PCI_REG_COMMAND_STATUS, orig_cmd);
    if size == 0 || !size.is_power_of_two() {
        return None;
    }
    Some((base, size))
}

fn cap_overlaps_ram(addr: u64, len: u64) -> bool {
    let start_pg = addr & !0xFFF;
    let Some(end_pg) = addr
        .checked_add(len)
        .and_then(|e| e.checked_add(0xFFF))
        .map(|e| e & !0xFFF)
    else {
        return true;
    };
    #[cfg(target_arch = "aarch64")]
    {
        const FOUR_GIB: u64 = 0x1_0000_0000;
        const QEMU_VIRT_RAM_BASE: u64 = 0x4000_0000;
        let ram_start = if crate::virtio_vsock::is_avf_platform() {
            crate::virtio_vsock::AVF_RAM_BASE as u64
        } else {
            QEMU_VIRT_RAM_BASE
        };
        end_pg <= start_pg || (start_pg < FOUR_GIB && end_pg > ram_start)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        const X86_PCI_HOLE_32_START: u64 = 0xC000_0000;
        end_pg <= start_pg || start_pg < X86_PCI_HOLE_32_START
    }
}

unsafe fn find_blk_bdf() -> Option<(u8, u8, u8)> {
    for dev in 0..PCI_MAX_DEV {
        let vd0 = pci_read_u32(0, dev, 0, PCI_REG_VENDOR_DEVICE);
        if (vd0 & 0xFFFF) as u16 == 0xFFFF {
            continue;
        }
        let hdr_type = pci_read_u8(0, dev, 0, PCI_REG_HEADER_TYPE + 2);
        let max_func = if (hdr_type & 0x80) != 0 {
            PCI_MAX_FUNC
        } else {
            1
        };
        for func in 0..max_func {
            let vd = pci_read_u32(0, dev, func, PCI_REG_VENDOR_DEVICE);
            if (vd & 0xFFFF) as u16 == VIRTIO_PCI_VENDOR_ID
                && (vd >> 16) as u16 == VIRTIO_PCI_DEVICE_ID_BLK
            {
                return Some((0, dev, func));
            }
        }
    }
    None
}

pub(super) unsafe fn probe_and_init() -> Option<BlkPciHw> {
    let (bus, dev, func) = find_blk_bdf()?;
    let cmd_status = pci_read_u32(bus, dev, func, PCI_REG_COMMAND_STATUS);
    let cmd = (cmd_status & 0xFFFF) as u16 | PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER;
    pci_write_u32(
        bus,
        dev,
        func,
        PCI_REG_COMMAND_STATUS,
        (cmd_status & 0xFFFF_0000) | u32::from(cmd),
    );
    if ((cmd_status >> 16) as u16 & PCI_STATUS_CAP_LIST) == 0 {
        return None;
    }

    let (mut common_pa, mut common_len) = (0u64, 0u64);
    let (mut notify_pa, mut notify_len, mut notify_mult) = (0u64, 0u64, 0u32);
    let (mut isr_pa, mut isr_len) = (0u64, 0u64);
    let (mut dev_pa, mut dev_len) = (0u64, 0u64);

    let mut cap_ptr = pci_read_u8(bus, dev, func, PCI_REG_CAP_PTR) & 0xFC;
    for _ in 0..PCI_MAX_CAPS {
        if cap_ptr < 0x40 {
            break;
        }
        let cap_id = pci_read_u8(bus, dev, func, cap_ptr);
        let next_ptr = pci_read_u8(bus, dev, func, cap_ptr + 1) & 0xFC;
        if cap_id == VIRTIO_PCI_CAP_ID_VENDOR {
            let cap_base = u16::from(cap_ptr);
            let cap_len = pci_read_u8(bus, dev, func, cap_ptr + 2);
            if cap_len >= 16 && cap_base + 16 <= 256 {
                let cfg_type = pci_read_u8(bus, dev, func, cap_ptr + 3);
                let bar = pci_read_u8(bus, dev, func, cap_ptr + 4);
                let off_lo = pci_read_u32(bus, dev, func, cap_ptr + 8);
                let len_lo = pci_read_u32(bus, dev, func, cap_ptr + 12);
                if len_lo == 0 {
                    cap_ptr = next_ptr;
                    continue;
                }
                if let Some((bar_base, bar_size)) = pci_read_bar_range(bus, dev, func, bar) {
                    let span = u64::from(len_lo);
                    let cap_end = u64::from(off_lo).checked_add(span);
                    if let (Some(addr), Some(end)) =
                        (bar_base.checked_add(u64::from(off_lo)), cap_end)
                    {
                        if end <= bar_size && !cap_overlaps_ram(addr, span) {
                            match cfg_type {
                                VIRTIO_PCI_CAP_COMMON_CFG if common_pa == 0 => {
                                    common_pa = addr;
                                    common_len = span;
                                }
                                VIRTIO_PCI_CAP_NOTIFY_CFG
                                    if notify_pa == 0 && cap_len >= 20 && cap_base + 20 <= 256 =>
                                {
                                    notify_pa = addr;
                                    notify_len = span;
                                    notify_mult = pci_read_u32(bus, dev, func, cap_ptr + 16);
                                }
                                VIRTIO_PCI_CAP_ISR_CFG if isr_pa == 0 => {
                                    isr_pa = addr;
                                    isr_len = span;
                                }
                                VIRTIO_PCI_CAP_DEVICE_CFG if dev_pa == 0 => {
                                    dev_pa = addr;
                                    dev_len = span;
                                }
                                _ => {}
                            }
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
    if common_pa == 0 || notify_pa == 0 || dev_pa == 0 || common_len < 0x38 || dev_len < 8 {
        return None;
    }

    let common = crate::paging::mmio_dma::map_kernel_mmio_range(common_pa, common_len)?;
    let notify_va_base = crate::paging::mmio_dma::map_kernel_mmio_range(notify_pa, notify_len)?;
    if notify_va_base == 0 {
        return None;
    }
    let dev_va = crate::paging::mmio_dma::map_kernel_mmio_range(dev_pa, dev_len)?;
    if isr_pa != 0 && crate::paging::mmio_dma::map_kernel_mmio_range(isr_pa, isr_len).is_none() {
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

    core::ptr::write_volatile((common + COMMON_QUEUE_SELECT) as *mut u16, 0);
    let max_sz = core::ptr::read_volatile((common + COMMON_QUEUE_SIZE) as *const u16);
    if max_sz < 4 {
        return None;
    }
    let qsize = max_sz.min(VIRTQ_RING_SIZE as u16);
    if !qsize.is_power_of_two() {
        return None;
    }

    let desc_ptr = (&raw mut BLK_DESC.0).cast::<VirtqDesc>();
    let avail_ptr = &raw mut BLK_AVAIL;
    let used_ptr = &raw mut BLK_USED;
    for i in 0..VIRTQ_RING_SIZE {
        core::ptr::write_volatile(desc_ptr.add(i), EMPTY_DESC);
        core::ptr::write_volatile(&raw mut (*avail_ptr).ring[i], 0);
        core::ptr::write_volatile(&raw mut (*used_ptr).ring[i], EMPTY_USED);
    }
    core::ptr::write_volatile(&raw mut (*avail_ptr).flags, 0);
    core::ptr::write_volatile(&raw mut (*avail_ptr).idx, 0);
    core::ptr::write_volatile(&raw mut (*used_ptr).flags, 0);
    core::ptr::write_volatile(&raw mut (*used_ptr).idx, 0);

    core::ptr::write_volatile((common + COMMON_QUEUE_SIZE) as *mut u16, qsize);
    let write_u64_split = |lo: u64, hi: u64, val: u64| {
        core::ptr::write_volatile(lo as *mut u32, (val & 0xFFFF_FFFF) as u32);
        core::ptr::write_volatile(hi as *mut u32, (val >> 32) as u32);
    };
    write_u64_split(
        common + COMMON_QUEUE_DESC_LO,
        common + COMMON_QUEUE_DESC_HI,
        desc_ptr as usize as u64,
    );
    write_u64_split(
        common + COMMON_QUEUE_AVAIL_LO,
        common + COMMON_QUEUE_AVAIL_HI,
        avail_ptr as usize as u64,
    );
    write_u64_split(
        common + COMMON_QUEUE_USED_LO,
        common + COMMON_QUEUE_USED_HI,
        used_ptr as usize as u64,
    );

    let notify_off = core::ptr::read_volatile((common + COMMON_QUEUE_NOTIFY_OFF) as *const u16);
    let notify_q_off = u64::from(notify_off).checked_mul(u64::from(notify_mult))?;
    if notify_q_off.checked_add(2)? > notify_len {
        return None;
    }
    let notify_q_pa = notify_pa.checked_add(notify_q_off)?;
    if cap_overlaps_ram(notify_q_pa, 2) {
        return None;
    }
    let notify_va = notify_va_base.checked_add(notify_q_off)?;
    fence(Ordering::SeqCst);
    core::ptr::write_volatile((common + COMMON_QUEUE_ENABLE) as *mut u16, 1);

    status |= VIRTIO_STATUS_DRIVER_OK;
    fence(Ordering::SeqCst);
    core::ptr::write_volatile(status_ptr, status);

    let cap_lo = core::ptr::read_volatile(dev_va as *const u32);
    let cap_hi = core::ptr::read_volatile((dev_va + 4) as *const u32);
    let capacity_sectors = u64::from(cap_lo) | (u64::from(cap_hi) << 32);
    super::BLK_CAPACITY_CACHE.store(capacity_sectors, Ordering::Release);

    Some(BlkPciHw {
        qsize,
        last_used: 0,
        common_va: common,
        notify_va,
        capacity_sectors,
        phys: VirtioBlkPhysCaps {
            common_pa,
            common_len,
            notify_pa,
            notify_len,
            notify_mult,
            isr_pa,
            isr_len,
            dev_pa,
            dev_len,
            capacity_sectors,
        },
    })
}

unsafe fn kick_and_wait(hw: &mut BlkPciHw) -> Result<u8, i64> {
    let avail_ptr = &raw mut BLK_AVAIL;
    let used_ptr = &raw const BLK_USED;
    let mask = hw.qsize - 1;
    let avail_idx = core::ptr::read_volatile(&raw const (*avail_ptr).idx);
    let slot = usize::from(avail_idx & mask);
    core::ptr::write_volatile(&raw mut (*avail_ptr).ring[slot], 0);
    fence(Ordering::Release);
    core::ptr::write_volatile(&raw mut (*avail_ptr).idx, avail_idx.wrapping_add(1));
    fence(Ordering::SeqCst);
    core::ptr::write_volatile(hw.notify_va as *mut u16, 0);

    for _ in 0..BLK_POLL_SPINS {
        let used_idx = core::ptr::read_volatile(&raw const (*used_ptr).idx);
        if used_idx != hw.last_used {
            fence(Ordering::Acquire);
            hw.last_used = hw.last_used.wrapping_add(1);
            return Ok(core::ptr::read_volatile(&raw const REQ_STATUS));
        }
        core::hint::spin_loop();
    }
    Err(-EIO)
}

unsafe fn program_data_chain(req_type: u32, lba: u64, byte_len: usize, dev_writes_data: bool) {
    core::ptr::write_volatile(
        &raw mut REQ_HDR,
        VirtioBlkReqHdr {
            req_type,
            reserved: 0,
            sector: lba,
        },
    );
    core::ptr::write_volatile(&raw mut REQ_STATUS, 0xFF);

    let desc_ptr = (&raw mut BLK_DESC.0).cast::<VirtqDesc>();
    core::ptr::write_volatile(
        desc_ptr.add(0),
        VirtqDesc {
            addr: (&raw const REQ_HDR) as usize as u64,
            len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
            flags: VIRTQ_DESC_F_NEXT,
            next: 1,
        },
    );
    core::ptr::write_volatile(
        desc_ptr.add(1),
        VirtqDesc {
            addr: (&raw const DMA_BUF.0) as usize as u64,
            len: byte_len as u32,
            flags: VIRTQ_DESC_F_NEXT
                | if dev_writes_data {
                    VIRTQ_DESC_F_WRITE
                } else {
                    0
                },
            next: 2,
        },
    );
    core::ptr::write_volatile(
        desc_ptr.add(2),
        VirtqDesc {
            addr: (&raw const REQ_STATUS) as usize as u64,
            len: 1,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        },
    );
}

pub(super) unsafe fn submit_read(
    hw: &mut BlkPciHw,
    lba: u64,
    byte_len: usize,
    buf: &mut [u8],
) -> Result<(), i64> {
    if byte_len == 0 || byte_len > READAHEAD_BYTES || buf.len() < byte_len {
        return Err(-EINVAL);
    }
    program_data_chain(VIRTIO_BLK_T_IN, lba, byte_len, true);
    let st = kick_and_wait(hw)?;
    if st != VIRTIO_BLK_S_OK {
        return Err(-EIO);
    }
    buf[..byte_len].copy_from_slice(&(&(*(&raw const DMA_BUF.0)))[..byte_len]);
    Ok(())
}

pub(super) unsafe fn submit_write(
    hw: &mut BlkPciHw,
    lba: u64,
    byte_len: usize,
    buf: &[u8],
) -> Result<(), i64> {
    if byte_len == 0 || byte_len > READAHEAD_BYTES || buf.len() < byte_len {
        return Err(-EINVAL);
    }
    (&mut (*(&raw mut DMA_BUF.0)))[..byte_len].copy_from_slice(&buf[..byte_len]);
    program_data_chain(VIRTIO_BLK_T_OUT, lba, byte_len, false);
    let st = kick_and_wait(hw)?;
    if st != VIRTIO_BLK_S_OK {
        return Err(-EIO);
    }
    Ok(())
}

pub(super) unsafe fn submit_flush(hw: &mut BlkPciHw) -> Result<(), i64> {
    core::ptr::write_volatile(
        &raw mut REQ_HDR,
        VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_FLUSH,
            reserved: 0,
            sector: 0,
        },
    );
    core::ptr::write_volatile(&raw mut REQ_STATUS, 0xFF);
    let desc_ptr = (&raw mut BLK_DESC.0).cast::<VirtqDesc>();
    core::ptr::write_volatile(
        desc_ptr.add(0),
        VirtqDesc {
            addr: (&raw const REQ_HDR) as usize as u64,
            len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
            flags: VIRTQ_DESC_F_NEXT,
            next: 1,
        },
    );
    core::ptr::write_volatile(
        desc_ptr.add(1),
        VirtqDesc {
            addr: (&raw const REQ_STATUS) as usize as u64,
            len: 1,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        },
    );
    let st = kick_and_wait(hw)?;
    if st != VIRTIO_BLK_S_OK && st != VIRTIO_BLK_S_UNSUPP {
        return Err(-EIO);
    }
    Ok(())
}
