//! Pure unprivileged userspace (`EL0t` / Ring-3) OASIS VirtIO 1.2 PCI `virtio-blk` driver.
//!
//! Consumes only two capability-gated microkernel hardware-resource syscalls:
//! - `HROS_SYS_DEV_MAP` (`0x1013`): maps the `virtio-blk-pci` (`0x1AF4:0x1042`) BAR MMIO pages
//!   (`Device-nGnRnE`, RW-NX) exclusively into this `EL0t` process.
//! - `HROS_SYS_DMA_ALLOC` (`0x1014`): allocates a physically contiguous, DMA-pinned bounce and
//!   VirtQueue descriptor ring region mapped RW-NX into `EL0t`.
//!
//! Once initialized, every sector read, write, and `VIRTIO_BLK_T_FLUSH` runs 100% in `EL0t`
//! with zero kernel syscalls per I/O operation.

#[cfg(all(not(test), feature = "servo_user"))]
use alloc::vec;
#[cfg(all(not(test), feature = "servo_user"))]
use alloc::vec::Vec;
#[cfg(all(not(test), feature = "servo_user"))]
use core::sync::atomic::{fence, AtomicU64, Ordering};

#[cfg(all(not(test), feature = "servo_user"))]
use libhr_common::{
    gpu::{
        VIRTIO_F_VERSION_1_HI, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER,
        VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
        VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    },
    syscall::{Ring3DmaBufInfo, Ring3VirtioDevInfo, DEV_KIND_VIRTIO_BLK},
};

#[cfg(all(not(test), feature = "servo_user"))]
use super::{BlockDevice, ERR_EINVAL, ERR_ENOSYS, ERR_IO, SECTOR_BYTES};

#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_DEV_FEAT_SEL: u64 = 0x00;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_DEV_FEAT: u64 = 0x04;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_DRV_FEAT_SEL: u64 = 0x08;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_DRV_FEAT: u64 = 0x0C;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_DEV_STATUS: u64 = 0x14;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_SELECT: u64 = 0x16;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_SIZE: u64 = 0x18;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_ENABLE: u64 = 0x1C;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_NOTIFY_OFF: u64 = 0x1E;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_DESC_LO: u64 = 0x20;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_DESC_HI: u64 = 0x24;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_AVAIL_LO: u64 = 0x28;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_AVAIL_HI: u64 = 0x2C;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_USED_LO: u64 = 0x30;
#[cfg(all(not(test), feature = "servo_user"))]
const COMMON_QUEUE_USED_HI: u64 = 0x34;

#[cfg(all(not(test), feature = "servo_user"))]
const VIRTIO_BLK_T_IN: u32 = 0;
#[cfg(all(not(test), feature = "servo_user"))]
const VIRTIO_BLK_T_OUT: u32 = 1;
#[cfg(all(not(test), feature = "servo_user"))]
const VIRTIO_BLK_T_FLUSH: u32 = 4;
#[cfg(all(not(test), feature = "servo_user"))]
const VIRTIO_BLK_S_OK: u8 = 0;
#[cfg(all(not(test), feature = "servo_user"))]
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

#[cfg(all(not(test), feature = "servo_user"))]
const VIRTQ_RING_SIZE: usize = 64;
#[cfg(all(not(test), feature = "servo_user"))]
const READAHEAD_SECTORS: usize = 128;
#[cfg(all(not(test), feature = "servo_user"))]
const READAHEAD_BYTES: usize = READAHEAD_SECTORS * SECTOR_BYTES;
#[cfg(all(not(test), feature = "servo_user"))]
const DMA_ALLOC_BYTES: usize = 128 * 1024;
#[cfg(all(not(test), feature = "servo_user"))]
const OFF_DESC: usize = 0x0000;
#[cfg(all(not(test), feature = "servo_user"))]
const OFF_AVAIL: usize = 0x1000;
#[cfg(all(not(test), feature = "servo_user"))]
const OFF_USED: usize = 0x2000;
#[cfg(all(not(test), feature = "servo_user"))]
const OFF_REQ_HDR: usize = 0x3000;
#[cfg(all(not(test), feature = "servo_user"))]
const OFF_REQ_STATUS: usize = 0x3040;
#[cfg(all(not(test), feature = "servo_user"))]
const OFF_DMA_BUF: usize = 0x4000;
#[cfg(all(not(test), feature = "servo_user"))]
const BLK_POLL_SPINS: u32 = 80_000_000;

#[cfg(all(not(test), feature = "servo_user"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[cfg(all(not(test), feature = "servo_user"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[cfg(all(not(test), feature = "servo_user"))]
#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; VIRTQ_RING_SIZE],
    used_event: u16,
}

#[cfg(all(not(test), feature = "servo_user"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[cfg(all(not(test), feature = "servo_user"))]
#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; VIRTQ_RING_SIZE],
    avail_event: u16,
}

#[cfg(all(not(test), feature = "servo_user"))]
extern "C" {
    fn hr_dev_map(dev_kind: i64, out_info: *mut Ring3VirtioDevInfo) -> i64;
    fn hr_dma_alloc(byte_len: usize, out_info: *mut Ring3DmaBufInfo) -> i64;
}

#[cfg(all(not(test), feature = "servo_user"))]
static EL0_BLK_OPS: AtomicU64 = AtomicU64::new(0);
#[cfg(all(not(test), feature = "servo_user"))]
static EL0_BLK_BYTES: AtomicU64 = AtomicU64::new(0);

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) fn el0_blk_stats() -> (u64, u64) {
    (
        EL0_BLK_OPS.load(Ordering::Relaxed),
        EL0_BLK_BYTES.load(Ordering::Relaxed),
    )
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) struct El0VirtioBlk {
    notify_q_va: u64,
    qsize: u16,
    last_used: u16,
    capacity_sectors: u64,
    dma_va: u64,
    dma_pa: u64,
    cache_valid: bool,
    cache_base_lba: u64,
    cache_sectors: usize,
    cache_data: Vec<u8>,
}

#[cfg(all(not(test), feature = "servo_user"))]
impl El0VirtioBlk {
    pub(super) fn probe() -> Result<Self, i64> {
        let mut dma = Ring3DmaBufInfo::default();
        // Allocate pinned DMA memory BEFORE claiming PCI MMIO so a DMA OOM never strands the
        // boot-time block transport without a running EL0t driver.
        // SAFETY: `dma` is a valid stack descriptor for `HROS_SYS_DMA_ALLOC`.
        let rc_dma = unsafe { hr_dma_alloc(DMA_ALLOC_BYTES, &raw mut dma) };
        if rc_dma < 0 {
            return Err(rc_dma);
        }
        if dma.user_va == 0 || dma.phys_addr == 0 || (dma.byte_len as usize) < DMA_ALLOC_BYTES {
            return Err(ERR_IO);
        }
        let mut dev = Ring3VirtioDevInfo::default();
        // SAFETY: `dev` is a valid stack descriptor for `HROS_SYS_DEV_MAP`.
        let rc_dev = unsafe { hr_dev_map(DEV_KIND_VIRTIO_BLK, &raw mut dev) };
        if rc_dev < 0 {
            return Err(rc_dev);
        }
        if dev.common_va == 0 || dev.notify_va == 0 || dev.capacity_sectors == 0 {
            return Err(ERR_ENOSYS);
        }

        // SAFETY: `dev.common_va` and `dev.notify_va` are mapped Device-nGnRnE pages exclusively
        // owned by this `EL0t` driver; `dma.user_va` backs `DMA_ALLOC_BYTES` zeroed contiguous RAM.
        unsafe {
            let common = dev.common_va;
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
                return Err(ERR_IO);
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
                return Err(ERR_IO);
            }

            core::ptr::write_volatile((common + COMMON_QUEUE_SELECT) as *mut u16, 0);
            let max_sz = core::ptr::read_volatile((common + COMMON_QUEUE_SIZE) as *const u16);
            let qsize = max_sz.min(VIRTQ_RING_SIZE as u16);
            if qsize < 4 || !qsize.is_power_of_two() {
                core::ptr::write_volatile(status_ptr, status | VIRTIO_STATUS_FAILED);
                return Err(ERR_IO);
            }
            core::ptr::write_volatile((common + COMMON_QUEUE_SIZE) as *mut u16, qsize);

            let write_u64_split = |lo: u64, hi: u64, val: u64| {
                core::ptr::write_volatile(lo as *mut u32, (val & 0xFFFF_FFFF) as u32);
                core::ptr::write_volatile(hi as *mut u32, (val >> 32) as u32);
            };
            write_u64_split(
                common + COMMON_QUEUE_DESC_LO,
                common + COMMON_QUEUE_DESC_HI,
                dma.phys_addr + OFF_DESC as u64,
            );
            write_u64_split(
                common + COMMON_QUEUE_AVAIL_LO,
                common + COMMON_QUEUE_AVAIL_HI,
                dma.phys_addr + OFF_AVAIL as u64,
            );
            write_u64_split(
                common + COMMON_QUEUE_USED_LO,
                common + COMMON_QUEUE_USED_HI,
                dma.phys_addr + OFF_USED as u64,
            );

            let notify_off =
                core::ptr::read_volatile((common + COMMON_QUEUE_NOTIFY_OFF) as *const u16);
            let notify_delta = u64::from(notify_off)
                .checked_mul(u64::from(dev.notify_off_mult))
                .ok_or(ERR_IO)?;
            if notify_delta + 2 > u64::from(dev.notify_len) {
                core::ptr::write_volatile(status_ptr, status | VIRTIO_STATUS_FAILED);
                return Err(ERR_IO);
            }
            let notify_q_va = dev.notify_va.checked_add(notify_delta).ok_or(ERR_IO)?;

            fence(Ordering::SeqCst);
            core::ptr::write_volatile((common + COMMON_QUEUE_ENABLE) as *mut u16, 1);
            status |= VIRTIO_STATUS_DRIVER_OK;
            fence(Ordering::SeqCst);
            core::ptr::write_volatile(status_ptr, status);

            crate::serial_log(b"[blk_drv] EL0t direct VirtIO-BLK PCI MMIO active");
            Ok(Self {
                notify_q_va,
                qsize,
                last_used: 0,
                capacity_sectors: dev.capacity_sectors,
                dma_va: dma.user_va,
                dma_pa: dma.phys_addr,
                cache_valid: false,
                cache_base_lba: 0,
                cache_sectors: 0,
                cache_data: vec![0u8; READAHEAD_BYTES],
            })
        }
    }

    unsafe fn kick_and_wait(&mut self) -> Result<u8, i64> {
        let avail_ptr = (self.dma_va as usize + OFF_AVAIL) as *mut VirtqAvail;
        let used_ptr = (self.dma_va as usize + OFF_USED) as *const VirtqUsed;
        let status_ptr = (self.dma_va as usize + OFF_REQ_STATUS) as *const u8;
        let mask = self.qsize - 1;
        let avail_idx = core::ptr::read_volatile(&raw const (*avail_ptr).idx);
        let slot = usize::from(avail_idx & mask);
        core::ptr::write_volatile(&raw mut (*avail_ptr).ring[slot], 0);
        fence(Ordering::Release);
        core::ptr::write_volatile(&raw mut (*avail_ptr).idx, avail_idx.wrapping_add(1));
        fence(Ordering::SeqCst);
        core::ptr::write_volatile(self.notify_q_va as *mut u16, 0);

        for _ in 0..BLK_POLL_SPINS {
            let used_idx = core::ptr::read_volatile(&raw const (*used_ptr).idx);
            if used_idx != self.last_used {
                fence(Ordering::Acquire);
                self.last_used = self.last_used.wrapping_add(1);
                return Ok(core::ptr::read_volatile(status_ptr));
            }
            core::hint::spin_loop();
        }
        Err(ERR_IO)
    }

    unsafe fn program_data_chain(
        &self,
        req_type: u32,
        lba: u64,
        byte_len: usize,
        dev_writes: bool,
    ) {
        let hdr_ptr = (self.dma_va as usize + OFF_REQ_HDR) as *mut VirtioBlkReqHdr;
        let status_ptr = (self.dma_va as usize + OFF_REQ_STATUS) as *mut u8;
        core::ptr::write_volatile(
            hdr_ptr,
            VirtioBlkReqHdr {
                req_type,
                reserved: 0,
                sector: lba,
            },
        );
        core::ptr::write_volatile(status_ptr, 0xFF);

        let desc_ptr = (self.dma_va as usize + OFF_DESC) as *mut VirtqDesc;
        core::ptr::write_volatile(
            desc_ptr.add(0),
            VirtqDesc {
                addr: self.dma_pa + OFF_REQ_HDR as u64,
                len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            },
        );
        core::ptr::write_volatile(
            desc_ptr.add(1),
            VirtqDesc {
                addr: self.dma_pa + OFF_DMA_BUF as u64,
                len: byte_len as u32,
                flags: VIRTQ_DESC_F_NEXT | if dev_writes { VIRTQ_DESC_F_WRITE } else { 0 },
                next: 2,
            },
        );
        core::ptr::write_volatile(
            desc_ptr.add(2),
            VirtqDesc {
                addr: self.dma_pa + OFF_REQ_STATUS as u64,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );
    }

    unsafe fn submit_read(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64> {
        let byte_len = dst.len();
        if byte_len == 0 || byte_len > READAHEAD_BYTES {
            return Err(ERR_EINVAL);
        }
        self.program_data_chain(VIRTIO_BLK_T_IN, lba, byte_len, true);
        let st = self.kick_and_wait()?;
        if st != VIRTIO_BLK_S_OK {
            return Err(ERR_IO);
        }
        let src_ptr = (self.dma_va as usize + OFF_DMA_BUF) as *const u8;
        core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), byte_len);
        Ok(())
    }

    unsafe fn submit_write(&mut self, lba: u64, src: &[u8]) -> Result<(), i64> {
        let byte_len = src.len();
        if byte_len == 0 || byte_len > READAHEAD_BYTES {
            return Err(ERR_EINVAL);
        }
        let dst_ptr = (self.dma_va as usize + OFF_DMA_BUF) as *mut u8;
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, byte_len);
        self.program_data_chain(VIRTIO_BLK_T_OUT, lba, byte_len, false);
        let st = self.kick_and_wait()?;
        if st != VIRTIO_BLK_S_OK {
            return Err(ERR_IO);
        }
        Ok(())
    }

    fn write_through_or_invalidate(&mut self, lba: u64, src: &[u8]) {
        if !self.cache_valid || src.is_empty() || !src.len().is_multiple_of(SECTOR_BYTES) {
            return;
        }
        let wr_sectors = (src.len() / SECTOR_BYTES) as u64;
        let wr_end = lba.saturating_add(wr_sectors);
        let cache_end = self
            .cache_base_lba
            .saturating_add(self.cache_sectors as u64);
        if wr_end <= self.cache_base_lba || lba >= cache_end {
            return;
        }
        if lba >= self.cache_base_lba && wr_end <= cache_end {
            let off = ((lba - self.cache_base_lba) as usize) * SECTOR_BYTES;
            self.cache_data[off..off + src.len()].copy_from_slice(src);
        } else {
            self.cache_valid = false;
        }
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
impl BlockDevice for El0VirtioBlk {
    fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64> {
        if dst.is_empty() || !dst.len().is_multiple_of(SECTOR_BYTES) {
            return Err(ERR_EINVAL);
        }
        let total = dst.len() / SECTOR_BYTES;
        if lba
            .checked_add(total as u64)
            .is_none_or(|end| end > self.capacity_sectors)
        {
            return Err(ERR_EINVAL);
        }
        if total == 1 {
            if self.cache_valid && lba >= self.cache_base_lba {
                let rel = lba - self.cache_base_lba;
                if rel < self.cache_sectors as u64 {
                    let off = (rel as usize) * SECTOR_BYTES;
                    dst.copy_from_slice(&self.cache_data[off..off + SECTOR_BYTES]);
                    EL0_BLK_OPS.fetch_add(1, Ordering::Relaxed);
                    EL0_BLK_BYTES.fetch_add(SECTOR_BYTES as u64, Ordering::Relaxed);
                    return Ok(());
                }
            }
            let avail = (self.capacity_sectors - lba).min(READAHEAD_SECTORS as u64) as usize;
            let byte_len = avail * SECTOR_BYTES;
            self.cache_valid = false;
            let mut tmp = core::mem::take(&mut self.cache_data);
            // SAFETY: Direct `EL0t` VirtIO-BLK MMIO + pinned DMA transfer.
            let res = unsafe { self.submit_read(lba, &mut tmp[..byte_len]) };
            self.cache_data = tmp;
            res?;
            self.cache_base_lba = lba;
            self.cache_sectors = avail;
            self.cache_valid = true;
            dst.copy_from_slice(&self.cache_data[..SECTOR_BYTES]);
            EL0_BLK_OPS.fetch_add(1, Ordering::Relaxed);
            EL0_BLK_BYTES.fetch_add(SECTOR_BYTES as u64, Ordering::Relaxed);
            return Ok(());
        }

        let mut done = 0usize;
        while done < total {
            let chunk = (total - done).min(READAHEAD_SECTORS);
            let off = done * SECTOR_BYTES;
            let len = chunk * SECTOR_BYTES;
            // SAFETY: Direct `EL0t` VirtIO-BLK MMIO + pinned DMA transfer.
            unsafe { self.submit_read(lba + done as u64, &mut dst[off..off + len])? };
            done += chunk;
        }
        EL0_BLK_OPS.fetch_add(1, Ordering::Relaxed);
        EL0_BLK_BYTES.fetch_add(dst.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), i64> {
        if src.is_empty() || !src.len().is_multiple_of(SECTOR_BYTES) {
            return Err(ERR_EINVAL);
        }
        let total = src.len() / SECTOR_BYTES;
        if lba
            .checked_add(total as u64)
            .is_none_or(|end| end > self.capacity_sectors)
        {
            return Err(ERR_EINVAL);
        }
        let mut done = 0usize;
        while done < total {
            let chunk = (total - done).min(READAHEAD_SECTORS);
            let off = done * SECTOR_BYTES;
            let len = chunk * SECTOR_BYTES;
            // SAFETY: Direct `EL0t` VirtIO-BLK MMIO + pinned DMA transfer.
            let wr = unsafe { self.submit_write(lba + done as u64, &src[off..off + len]) };
            if let Err(e) = wr {
                self.cache_valid = false;
                return Err(e);
            }
            self.write_through_or_invalidate(lba + done as u64, &src[off..off + len]);
            done += chunk;
        }
        EL0_BLK_OPS.fetch_add(1, Ordering::Relaxed);
        EL0_BLK_BYTES.fetch_add(src.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i64> {
        // SAFETY: Direct `EL0t` `VIRTIO_BLK_T_FLUSH` descriptor over owned MMIO + DMA.
        unsafe {
            let hdr_ptr = (self.dma_va as usize + OFF_REQ_HDR) as *mut VirtioBlkReqHdr;
            let status_ptr = (self.dma_va as usize + OFF_REQ_STATUS) as *mut u8;
            core::ptr::write_volatile(
                hdr_ptr,
                VirtioBlkReqHdr {
                    req_type: VIRTIO_BLK_T_FLUSH,
                    reserved: 0,
                    sector: 0,
                },
            );
            core::ptr::write_volatile(status_ptr, 0xFF);
            let desc_ptr = (self.dma_va as usize + OFF_DESC) as *mut VirtqDesc;
            core::ptr::write_volatile(
                desc_ptr.add(0),
                VirtqDesc {
                    addr: self.dma_pa + OFF_REQ_HDR as u64,
                    len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                    flags: VIRTQ_DESC_F_NEXT,
                    next: 1,
                },
            );
            core::ptr::write_volatile(
                desc_ptr.add(1),
                VirtqDesc {
                    addr: self.dma_pa + OFF_REQ_STATUS as u64,
                    len: 1,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            let st = self.kick_and_wait()?;
            if st != VIRTIO_BLK_S_OK && st != VIRTIO_BLK_S_UNSUPP {
                return Err(ERR_IO);
            }
            Ok(())
        }
    }
}
