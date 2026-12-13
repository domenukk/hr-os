//! Modern OASIS VirtIO 1.0+ PCI & VirtIO-MMIO transport for VirtIO-GPU (`0x1AF4:0x1050`).
//!
//! Performs PCI capability discovery (`COMMON_CFG`, `NOTIFY_CFG`, `ISR_CFG`, `DEVICE_CFG`,
//! `SHARED_MEMORY_CFG`), 64-bit BAR high-MMIO mapping (`>= 4 GiB` supervisor-only uncacheable),
//! strict `VIRTIO_F_VERSION_1` feature negotiation, split-virtqueue descriptor chaining, and
//! deterministic doorbell + used-ring synchronization.

use core::sync::atomic::{fence, Ordering};

use libhr_common::{
    gpu::{
        VirtioGpuConfig, PCI_CMD_BUS_MASTER, PCI_CMD_MEMORY_SPACE, PCI_REG_BAR0, PCI_REG_CAP_PTR,
        PCI_REG_COMMAND_STATUS, PCI_REG_HEADER_TYPE, PCI_REG_VENDOR_DEVICE, PCI_STATUS_CAP_LIST,
        VIRTIO_F_VERSION_1_HI, VIRTIO_GPU_F_CONTEXT_INIT, VIRTIO_GPU_F_EDID,
        VIRTIO_GPU_F_RESOURCE_BLOB, VIRTIO_GPU_F_RESOURCE_UUID, VIRTIO_GPU_F_VIRGL,
        VIRTIO_GPU_QUEUE_CONTROL, VIRTIO_GPU_QUEUE_CURSOR, VIRTIO_PCI_CAP_COMMON_CFG,
        VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ID_VENDOR, VIRTIO_PCI_CAP_ISR_CFG,
        VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_SHARED_MEMORY_CFG, VIRTIO_PCI_DEVICE_ID_GPU,
        VIRTIO_PCI_VENDOR_ID, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER,
        VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
        VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    },
    syscall::{EINVAL, ENOSYS, ETIMEDOUT},
};

/// Maximum split-virtqueue depth per queue (power of two, `<= device max`).
pub(crate) const VIRTQ_RING_SIZE: usize = 64;
/// Fallback spin ceiling when timer ticks are not yet advancing (e.g. pre-STI early init).
const VIRTQ_POLL_SPINS_FLOOR: u64 = 200_000_000;
/// Wall-clock timeout in OS timer ticks (`10 s` at `1000 Hz`) once timer ticks are advancing.
const VIRTQ_TIMEOUT_TICKS: u64 = 10_000;
/// Spin cadence for sampling the OS tick counter outside the sub-millisecond fast path.
const VIRTQ_TICK_CHECK_MASK: u64 = 0xFFF;
/// Fast-path spin budget before yielding the vCPU on cold host-GPU shader compiles.
const VIRTQ_YIELD_SPIN_THRESHOLD: u64 = 65_536;
const PCI_MAX_BUS: u8 = 8;
const PCI_MAX_DEV: u8 = 32;
const PCI_MAX_FUNC: u8 = 8;
const PCI_MAX_CAPS: usize = 48;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
const PCI_CONFIG_ADDRESS_PORT: i64 = 0x0CF8;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
const PCI_CONFIG_DATA_PORT: i64 = 0x0CFC;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const AARCH64_VIRT_ECAM_BASE: u64 = 0x3F00_0000;

// Modern VirtIO PCI common configuration MMIO offsets (OASIS VirtIO 1.2 §4.1.4.3).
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

/// A single scatter-gather DMA descriptor segment passed to [`VirtioTransport::submit_chain`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct DmaSegment {
    pub phys_addr: u64,
    pub len: u32,
    pub device_writable: bool,
}

/// Abstract synchronous VirtIO-GPU transport implemented by real PCI hardware and host unit-test mocks.
pub(crate) trait VirtioTransport {
    fn negotiated_features(&self) -> u64;
    fn device_config(&self) -> VirtioGpuConfig;
    fn has_cursor_queue(&self) -> bool;
    fn shm_region(&self) -> Option<(u64, u64)>;
    fn submit_chain(&mut self, queue_idx: u16, segments: &[DmaSegment]) -> Result<u32, i64>;
}

// ─── Split Virtqueue DMA Ring Storage (Low Identity-Mapped Static BSS) ───────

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

const EMPTY_DESC: VirtqDesc = VirtqDesc {
    addr: 0,
    len: 0,
    flags: 0,
    next: 0,
};
const EMPTY_USED: VirtqUsedElem = VirtqUsedElem { id: 0, len: 0 };

static mut CTRL_DESC: VirtqDescTable = VirtqDescTable([EMPTY_DESC; VIRTQ_RING_SIZE]);
static mut CTRL_AVAIL: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; VIRTQ_RING_SIZE],
    used_event: 0,
};
static mut CTRL_USED: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [EMPTY_USED; VIRTQ_RING_SIZE],
    avail_event: 0,
};

static mut CURSOR_DESC: VirtqDescTable = VirtqDescTable([EMPTY_DESC; VIRTQ_RING_SIZE]);
static mut CURSOR_AVAIL: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; VIRTQ_RING_SIZE],
    used_event: 0,
};
static mut CURSOR_USED: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [EMPTY_USED; VIRTQ_RING_SIZE],
    avail_event: 0,
};

struct ActiveQueue {
    size: u16,
    next_desc: u16,
    last_used_idx: u16,
    notify_addr: u64,
    desc_ptr: *mut VirtqDesc,
    avail_ptr: *mut VirtqAvail,
    used_ptr: *const VirtqUsed,
}

// SAFETY: Access to `ActiveQueue` is strictly serialized by the global VirtIO-GPU spinlock.
unsafe impl Send for ActiveQueue {}

#[derive(Debug, Clone, Copy, Default)]
struct DiscoveredCaps {
    common_base: u64,
    common_len: u64,
    notify_base: u64,
    notify_len: u64,
    notify_off_mult: u32,
    isr_base: u64,
    isr_len: u64,
    device_base: u64,
    device_len: u64,
    shm_base: u64,
    shm_len: u64,
}

/// Active modern VirtIO 1.0+ PCI GPU transport instance.
pub(crate) struct PciVirtioTransport {
    pub(crate) bdf: (u8, u8, u8),
    features: u64,
    config: VirtioGpuConfig,
    shm: Option<(u64, u64)>,
    controlq: ActiveQueue,
    cursorq: Option<ActiveQueue>,
}

// ─── Architecture PCI Config Space Access ────────────────────────────────────

#[inline]
unsafe fn pci_read_u32(_bus: u8, _dev: u8, _func: u8, offset: u8) -> u32 {
    let _aligned = offset & 0xFC;
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let addr: u32 = 0x8000_0000
            | (u32::from(_bus) << 16)
            | (u32::from(_dev) << 11)
            | (u32::from(_func) << 8)
            | u32::from(_aligned);
        crate::hw_io::hr_io_write_u32(PCI_CONFIG_ADDRESS_PORT, i64::from(addr));
        crate::hw_io::hr_io_read_u32(PCI_CONFIG_DATA_PORT) as u32
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        let addr = AARCH64_VIRT_ECAM_BASE
            | (u64::from(_bus) << 20)
            | (u64::from(_dev) << 15)
            | (u64::from(_func) << 12)
            | u64::from(_aligned);
        core::ptr::read_volatile(addr as *const u32)
    }
    #[cfg(not(all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        0xFFFF_FFFF
    }
}

#[inline]
unsafe fn pci_write_u32(_bus: u8, _dev: u8, _func: u8, offset: u8, _val: u32) {
    let _aligned = offset & 0xFC;
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let addr: u32 = 0x8000_0000
            | (u32::from(_bus) << 16)
            | (u32::from(_dev) << 11)
            | (u32::from(_func) << 8)
            | u32::from(_aligned);
        crate::hw_io::hr_io_write_u32(PCI_CONFIG_ADDRESS_PORT, i64::from(addr));
        crate::hw_io::hr_io_write_u32(PCI_CONFIG_DATA_PORT, i64::from(_val));
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        let addr = AARCH64_VIRT_ECAM_BASE
            | (u64::from(_bus) << 20)
            | (u64::from(_dev) << 15)
            | (u64::from(_func) << 12)
            | u64::from(_aligned);
        core::ptr::write_volatile(addr as *mut u32, _val);
    }
}

#[inline]
unsafe fn pci_read_u8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let shift = u32::from(offset & 3) * 8;
    ((pci_read_u32(bus, dev, func, offset) >> shift) & 0xFF) as u8
}

#[inline]
unsafe fn pci_read_bar_base(bus: u8, dev: u8, func: u8, bar: u8) -> Option<u64> {
    if bar >= 6 {
        return None;
    }
    let reg = PCI_REG_BAR0 + bar * 4;
    let lo = pci_read_u32(bus, dev, func, reg);
    // Reject I/O-space BARs (bit 0 == 1) and unassigned BARs.
    if (lo & 0x1) != 0 {
        return None;
    }
    let mem_type = (lo >> 1) & 0x3;
    let base_lo = u64::from(lo & !0x0Fu32);
    if mem_type == 0x2 {
        if bar >= 5 {
            return None;
        }
        let hi = pci_read_u32(bus, dev, func, reg + 4);
        let full = (u64::from(hi) << 32) | base_lo;
        (full != 0).then_some(full)
    } else {
        (base_lo != 0).then_some(base_lo)
    }
}

#[inline]
unsafe fn mmio_read_u8(addr: u64) -> u8 {
    core::ptr::read_volatile(addr as *const u8)
}

#[inline]
unsafe fn mmio_write_u8(addr: u64, val: u8) {
    core::ptr::write_volatile(addr as *mut u8, val);
}

#[inline]
unsafe fn mmio_read_u16(addr: u64) -> u16 {
    core::ptr::read_volatile(addr as *const u16)
}

#[inline]
unsafe fn mmio_write_u16(addr: u64, val: u16) {
    core::ptr::write_volatile(addr as *mut u16, val);
}

#[inline]
unsafe fn mmio_read_u32(addr: u64) -> u32 {
    core::ptr::read_volatile(addr as *const u32)
}

#[inline]
unsafe fn mmio_write_u32(addr: u64, val: u32) {
    core::ptr::write_volatile(addr as *mut u32, val);
}

#[inline]
unsafe fn mmio_write_u64_split(lo_addr: u64, hi_addr: u64, val: u64) {
    mmio_write_u32(lo_addr, (val & 0xFFFF_FFFF) as u32);
    mmio_write_u32(hi_addr, (val >> 32) as u32);
}

unsafe fn find_virtio_gpu_bdf() -> Option<(u8, u8, u8)> {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    if crate::virtio_vsock::is_avf_platform() {
        return None;
    }
    for bus in 0..PCI_MAX_BUS {
        for dev in 0..PCI_MAX_DEV {
            let vd0 = pci_read_u32(bus, dev, 0, PCI_REG_VENDOR_DEVICE);
            let vendor0 = (vd0 & 0xFFFF) as u16;
            if vendor0 == 0xFFFF {
                continue;
            }
            let hdr_type = pci_read_u8(bus, dev, 0, PCI_REG_HEADER_TYPE + 2);
            let max_func = if (hdr_type & 0x80) != 0 {
                PCI_MAX_FUNC
            } else {
                1
            };
            for func in 0..max_func {
                let vd = pci_read_u32(bus, dev, func, PCI_REG_VENDOR_DEVICE);
                let vendor = (vd & 0xFFFF) as u16;
                let device = (vd >> 16) as u16;
                if vendor == VIRTIO_PCI_VENDOR_ID && device == VIRTIO_PCI_DEVICE_ID_GPU {
                    return Some((bus, dev, func));
                }
            }
        }
    }
    None
}

unsafe fn parse_virtio_caps(bus: u8, dev: u8, func: u8) -> Option<DiscoveredCaps> {
    let cmd_status = pci_read_u32(bus, dev, func, PCI_REG_COMMAND_STATUS);
    let status = (cmd_status >> 16) as u16;
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return None;
    }
    let mut caps = DiscoveredCaps::default();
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
                let shmid = pci_read_u8(bus, dev, func, cap_ptr + 5);
                let offset_lo = pci_read_u32(bus, dev, func, cap_ptr + 8);
                let length_lo = pci_read_u32(bus, dev, func, cap_ptr + 12);
                if let Some(bar_base) = pci_read_bar_base(bus, dev, func, bar) {
                    if cfg_type == VIRTIO_PCI_CAP_SHARED_MEMORY_CFG {
                        if shmid == libhr_common::gpu::VIRTIO_GPU_SHM_ID_HOST_VISIBLE {
                            let (off64, len64) = if cap_len >= 24 && cap_base + 24 <= 256 {
                                let off_hi = pci_read_u32(bus, dev, func, cap_ptr + 16);
                                let len_hi = pci_read_u32(bus, dev, func, cap_ptr + 20);
                                (
                                    (u64::from(off_hi) << 32) | u64::from(offset_lo),
                                    (u64::from(len_hi) << 32) | u64::from(length_lo),
                                )
                            } else {
                                (u64::from(offset_lo), u64::from(length_lo))
                            };
                            if let Some(addr) = bar_base.checked_add(off64) {
                                if caps.shm_base == 0 && len64 > 0 {
                                    caps.shm_base = addr;
                                    caps.shm_len = len64;
                                }
                            }
                        }
                    } else if let Some(addr) = bar_base.checked_add(u64::from(offset_lo)) {
                        let span = u64::from(length_lo).max(4096);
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
                                caps.notify_off_mult = pci_read_u32(bus, dev, func, cap_ptr + 16);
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

unsafe fn setup_queue(
    common: u64,
    notify_base: u64,
    notify_off_mult: u32,
    queue_idx: u16,
    desc_ptr: *mut VirtqDesc,
    avail_ptr: *mut VirtqAvail,
    used_ptr: *mut VirtqUsed,
) -> Option<ActiveQueue> {
    mmio_write_u16(common + COMMON_QUEUE_SELECT, queue_idx);
    let max_size = mmio_read_u16(common + COMMON_QUEUE_SIZE);
    if max_size < 4 {
        return None;
    }
    let qsize = max_size.min(VIRTQ_RING_SIZE as u16);
    if !qsize.is_power_of_two() {
        return None;
    }
    for i in 0..VIRTQ_RING_SIZE {
        core::ptr::write_volatile(desc_ptr.add(i), EMPTY_DESC);
    }
    core::ptr::write_volatile(&raw mut (*avail_ptr).flags, 0);
    core::ptr::write_volatile(&raw mut (*avail_ptr).idx, 0);
    core::ptr::write_volatile(&raw mut (*avail_ptr).used_event, 0);
    for i in 0..VIRTQ_RING_SIZE {
        core::ptr::write_volatile(&raw mut (*avail_ptr).ring[i], 0);
    }
    core::ptr::write_volatile(&raw mut (*used_ptr).flags, 0);
    core::ptr::write_volatile(&raw mut (*used_ptr).idx, 0);
    core::ptr::write_volatile(&raw mut (*used_ptr).avail_event, 0);
    for i in 0..VIRTQ_RING_SIZE {
        core::ptr::write_volatile(&raw mut (*used_ptr).ring[i], EMPTY_USED);
    }

    mmio_write_u16(common + COMMON_QUEUE_SIZE, qsize);
    mmio_write_u64_split(
        common + COMMON_QUEUE_DESC_LO,
        common + COMMON_QUEUE_DESC_HI,
        desc_ptr as usize as u64,
    );
    mmio_write_u64_split(
        common + COMMON_QUEUE_AVAIL_LO,
        common + COMMON_QUEUE_AVAIL_HI,
        avail_ptr as usize as u64,
    );
    mmio_write_u64_split(
        common + COMMON_QUEUE_USED_LO,
        common + COMMON_QUEUE_USED_HI,
        used_ptr as usize as u64,
    );
    let notify_off = mmio_read_u16(common + COMMON_QUEUE_NOTIFY_OFF);
    let notify_phys =
        notify_base.checked_add(u64::from(notify_off) * u64::from(notify_off_mult))?;
    let notify_addr = crate::paging::mmio_dma::map_kernel_mmio_range(notify_phys, 4096)?;
    fence(Ordering::SeqCst);
    mmio_write_u16(common + COMMON_QUEUE_ENABLE, 1);

    Some(ActiveQueue {
        size: qsize,
        next_desc: 0,
        last_used_idx: 0,
        notify_addr,
        desc_ptr,
        avail_ptr,
        used_ptr: used_ptr as *const VirtqUsed,
    })
}

impl PciVirtioTransport {
    /// Probes PCI for a modern VirtIO-GPU device (`0x1AF4:0x1050`), maps its 32/64-bit MMIO BARs
    /// as supervisor-only uncacheable memory, negotiates VirtIO 1.0+ features, and brings up
    /// `controlq` (0) and optional `cursorq` (1).
    ///
    /// # Safety
    /// Must be invoked once at supervisor privilege with paging active.
    pub(crate) unsafe fn probe_and_init() -> Option<Self> {
        let (bus, dev, func) = find_virtio_gpu_bdf()?;

        // Enable Memory Space + Bus Mastering so DMA and MMIO BAR accesses succeed.
        let cmd_status = pci_read_u32(bus, dev, func, PCI_REG_COMMAND_STATUS);
        let cmd = (cmd_status & 0xFFFF) as u16 | PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER;
        pci_write_u32(
            bus,
            dev,
            func,
            PCI_REG_COMMAND_STATUS,
            (cmd_status & 0xFFFF_0000) | u32::from(cmd),
        );

        let Some(caps) = parse_virtio_caps(bus, dev, func) else {
            super::serial_write_str("[HROS-GPU] probe fail: missing virtio pci caps\r\n");
            return None;
        };

        let (Some(common), Some(_notify_va), Some(device_va)) = (
            crate::paging::mmio_dma::map_kernel_mmio_range(caps.common_base, caps.common_len),
            crate::paging::mmio_dma::map_kernel_mmio_range(caps.notify_base, caps.notify_len),
            crate::paging::mmio_dma::map_kernel_mmio_range(caps.device_base, caps.device_len),
        ) else {
            super::serial_write_str("[HROS-GPU] probe fail: map_kernel_mmio_range common=");
            super::serial_write_hex(caps.common_base);
            super::serial_write_str(" notify=");
            super::serial_write_hex(caps.notify_base);
            super::serial_write_str(" device=");
            super::serial_write_hex(caps.device_base);
            super::serial_write_str("\r\n");
            return None;
        };
        if caps.isr_base != 0
            && crate::paging::mmio_dma::map_kernel_mmio_range(caps.isr_base, caps.isr_len).is_none()
        {
            super::serial_write_str("[HROS-GPU] WARN: optional ISR MMIO mapping failed\r\n");
        }

        // 1. Reset device and await completion.
        mmio_write_u8(common + COMMON_DEV_STATUS, 0);
        for _ in 0..1_000_000u32 {
            if mmio_read_u8(common + COMMON_DEV_STATUS) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // 2. ACKNOWLEDGE | DRIVER.
        let mut status = VIRTIO_STATUS_ACKNOWLEDGE;
        mmio_write_u8(common + COMMON_DEV_STATUS, status);
        status |= VIRTIO_STATUS_DRIVER;
        mmio_write_u8(common + COMMON_DEV_STATUS, status);

        // 3. Negotiate VirtIO 1.0+ & GPU feature bits.
        mmio_write_u32(common + COMMON_DEV_FEAT_SEL, 0);
        let dev_feat_lo = mmio_read_u32(common + COMMON_DEV_FEAT);
        mmio_write_u32(common + COMMON_DEV_FEAT_SEL, 1);
        let dev_feat_hi = mmio_read_u32(common + COMMON_DEV_FEAT);

        if (dev_feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            mmio_write_u8(common + COMMON_DEV_STATUS, status | VIRTIO_STATUS_FAILED);
            return None;
        }

        let supported_gpu_lo = (VIRTIO_GPU_F_VIRGL
            | VIRTIO_GPU_F_EDID
            | VIRTIO_GPU_F_RESOURCE_UUID
            | VIRTIO_GPU_F_RESOURCE_BLOB
            | VIRTIO_GPU_F_CONTEXT_INIT) as u32;
        let drv_feat_lo = dev_feat_lo & supported_gpu_lo;
        let drv_feat_hi = VIRTIO_F_VERSION_1_HI;

        mmio_write_u32(common + COMMON_DRV_FEAT_SEL, 0);
        mmio_write_u32(common + COMMON_DRV_FEAT, drv_feat_lo);
        mmio_write_u32(common + COMMON_DRV_FEAT_SEL, 1);
        mmio_write_u32(common + COMMON_DRV_FEAT, drv_feat_hi);

        status |= VIRTIO_STATUS_FEATURES_OK;
        mmio_write_u8(common + COMMON_DEV_STATUS, status);
        if (mmio_read_u8(common + COMMON_DEV_STATUS) & VIRTIO_STATUS_FEATURES_OK) == 0 {
            mmio_write_u8(common + COMMON_DEV_STATUS, status | VIRTIO_STATUS_FAILED);
            return None;
        }

        // 4. Configure `controlq` (0) and optional `cursorq` (1).
        let num_queues = mmio_read_u16(common + COMMON_NUM_QUEUES);
        let Some(controlq) = setup_queue(
            common,
            caps.notify_base,
            caps.notify_off_mult,
            VIRTIO_GPU_QUEUE_CONTROL,
            (&raw mut CTRL_DESC.0).cast::<VirtqDesc>(),
            &raw mut CTRL_AVAIL,
            &raw mut CTRL_USED,
        ) else {
            super::serial_write_str("[HROS-GPU] probe fail: setup_queue controlq\r\n");
            mmio_write_u8(common + COMMON_DEV_STATUS, status | VIRTIO_STATUS_FAILED);
            return None;
        };

        let cursorq = if num_queues > 1 {
            setup_queue(
                common,
                caps.notify_base,
                caps.notify_off_mult,
                VIRTIO_GPU_QUEUE_CURSOR,
                (&raw mut CURSOR_DESC.0).cast::<VirtqDesc>(),
                &raw mut CURSOR_AVAIL,
                &raw mut CURSOR_USED,
            )
        } else {
            None
        };

        // 5. DRIVER_OK.
        status |= VIRTIO_STATUS_DRIVER_OK;
        fence(Ordering::SeqCst);
        mmio_write_u8(common + COMMON_DEV_STATUS, status);

        let config = VirtioGpuConfig {
            events_read: mmio_read_u32(device_va),
            events_clear: mmio_read_u32(device_va + 4),
            num_scanouts: mmio_read_u32(device_va + 8),
            num_capsets: mmio_read_u32(device_va + 12),
        };
        let features = u64::from(drv_feat_lo) | (u64::from(drv_feat_hi) << 32);
        let shm = (caps.shm_base != 0 && caps.shm_len > 0).then_some((caps.shm_base, caps.shm_len));

        Some(Self {
            bdf: (bus, dev, func),
            features,
            config,
            shm,
            controlq,
            cursorq,
        })
    }
}

impl ActiveQueue {
    unsafe fn submit_sync(&mut self, queue_idx: u16, segments: &[DmaSegment]) -> Result<u32, i64> {
        if segments.is_empty() || segments.len() > usize::from(self.size) {
            return Err(-EINVAL);
        }
        let mask = self.size - 1;
        let head = self.next_desc & mask;
        for (i, seg) in segments.iter().enumerate() {
            if seg.phys_addr == 0 || seg.len == 0 {
                return Err(-EINVAL);
            }
            let idx = (head.wrapping_add(i as u16)) & mask;
            let next = (head.wrapping_add((i + 1) as u16)) & mask;
            let mut flags = if seg.device_writable {
                VIRTQ_DESC_F_WRITE
            } else {
                0
            };
            if i + 1 < segments.len() {
                flags |= VIRTQ_DESC_F_NEXT;
            }
            core::ptr::write_volatile(
                self.desc_ptr.add(usize::from(idx)),
                VirtqDesc {
                    addr: seg.phys_addr,
                    len: seg.len,
                    flags,
                    next,
                },
            );
        }
        self.next_desc = head.wrapping_add(segments.len() as u16) & mask;

        let avail_idx = core::ptr::read_volatile(&raw const (*self.avail_ptr).idx);
        let ring_slot = usize::from(avail_idx & mask);
        core::ptr::write_volatile(&raw mut (*self.avail_ptr).ring[ring_slot], head);
        fence(Ordering::Release);
        core::ptr::write_volatile(&raw mut (*self.avail_ptr).idx, avail_idx.wrapping_add(1));
        fence(Ordering::SeqCst);

        mmio_write_u16(self.notify_addr, queue_idx);

        let target_used = self.last_used_idx.wrapping_add(1);
        let start_ticks = read_gpu_poll_ticks();
        let mut ticks_observed = false;
        let mut spin: u64 = 0;
        loop {
            let cur_used = core::ptr::read_volatile(&raw const (*self.used_ptr).idx);
            if cur_used != self.last_used_idx {
                fence(Ordering::Acquire);
                let used_slot = usize::from(self.last_used_idx & mask);
                let elem = core::ptr::read_volatile(&raw const (*self.used_ptr).ring[used_slot]);
                self.last_used_idx = target_used;
                return Ok(elem.len);
            }
            spin = spin.wrapping_add(1);
            let slow_yield = ticks_observed && spin >= VIRTQ_YIELD_SPIN_THRESHOLD;
            if slow_yield || (spin & VIRTQ_TICK_CHECK_MASK) == 0 {
                let now_ticks = read_gpu_poll_ticks();
                if now_ticks != start_ticks {
                    ticks_observed = true;
                    if now_ticks.wrapping_sub(start_ticks) >= VIRTQ_TIMEOUT_TICKS {
                        return Err(-ETIMEDOUT);
                    }
                } else if !ticks_observed && spin >= VIRTQ_POLL_SPINS_FLOOR {
                    return Err(-ETIMEDOUT);
                }
            }
            if slow_yield {
                yield_slow_poll_cpu();
            } else {
                core::hint::spin_loop();
            }
        }
    }
}

#[inline]
fn read_gpu_poll_ticks() -> u64 {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        // SAFETY: Reading the atomic timer tick counter is safe in Ring-0 kernel context.
        unsafe { crate::interrupts::hr_get_ticks().max(0) as u64 }
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        // SAFETY: `CNTVCT_EL0`/`CNTFRQ_EL0` are readable at EL1.
        unsafe { crate::interrupts_aarch64::read_monotonic_os_ticks().max(0) as u64 }
    }
    #[cfg(not(target_os = "none"))]
    {
        0
    }
}

#[inline]
fn yield_slow_poll_cpu() {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        const RFLAGS_IF_MASK: u64 = 1 << 9;
        let rflags: u64;
        // SAFETY: Supervisor-only RFLAGS check; `hlt` executes only when IF=1 and live timer ticks
        // have already been observed advancing on this CPU.
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {flags}",
                flags = out(reg) rflags,
                options(nomem, preserves_flags),
            );
            if (rflags & RFLAGS_IF_MASK) != 0 {
                core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
                return;
            }
        }
    }
    core::hint::spin_loop();
}

impl VirtioTransport for PciVirtioTransport {
    fn negotiated_features(&self) -> u64 {
        self.features
    }

    fn device_config(&self) -> VirtioGpuConfig {
        self.config
    }

    fn has_cursor_queue(&self) -> bool {
        self.cursorq.is_some()
    }

    fn shm_region(&self) -> Option<(u64, u64)> {
        self.shm
    }

    fn submit_chain(&mut self, queue_idx: u16, segments: &[DmaSegment]) -> Result<u32, i64> {
        let q = match queue_idx {
            VIRTIO_GPU_QUEUE_CONTROL => &mut self.controlq,
            VIRTIO_GPU_QUEUE_CURSOR => self.cursorq.as_mut().ok_or(-ENOSYS)?,
            _ => return Err(-EINVAL),
        };
        // SAFETY: `ActiveQueue` owns statically allocated 4 KiB-aligned DMA rings and is locked.
        unsafe { q.submit_sync(queue_idx, segments) }
    }
}
