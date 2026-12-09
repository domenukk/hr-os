//! Modern OASIS VirtIO 1.2 PCI `virtio-blk` (`0x1AF4:0x1042`) block driver with a 64 KiB
//! (8-slot × 8 KiB / 16-sector) coherent LRU sector cache.
//!
//! Supports `crosvm` PCI CAM (`0x0001_0000`, stride `dev << 11`) on Android AVF / pKVM, QEMU `virt`
//! PCIe ECAM (`0x3F00_0000`) on AArch64, and `0x0CF8`/`0x0CFC` PCI Config Mechanism 1 on `x86_64`.

#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use core::sync::atomic::fence;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use libhr_common::gpu::{
    PCI_CMD_BUS_MASTER, PCI_CMD_MEMORY_SPACE, PCI_REG_BAR0, PCI_REG_CAP_PTR,
    PCI_REG_COMMAND_STATUS, PCI_REG_HEADER_TYPE, PCI_REG_VENDOR_DEVICE, PCI_STATUS_CAP_LIST,
    VIRTIO_F_VERSION_1_HI, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_ID_VENDOR, VIRTIO_PCI_CAP_ISR_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
    VIRTIO_PCI_VENDOR_ID, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};
use libhr_common::syscall::{EINVAL, EIO};

pub const VIRTIO_PCI_DEVICE_ID_BLK: u16 = 0x1042;
pub const SECTOR_BYTES: usize = 512;
/// Maximum bulk DMA bounce-buffer transfer size (128 sectors = 64 KiB).
pub const READAHEAD_SECTORS: usize = 128;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const READAHEAD_BYTES: usize = READAHEAD_SECTORS * SECTOR_BYTES;
/// 8-slot × 16-sector (8 KiB/slot = 64 KiB total) LRU sector cache for alternating FAT/bitmap/dir reads.
pub const CACHE_SLOTS: usize = 8;
pub const CACHE_SLOT_SECTORS: usize = 16;
#[cfg(any(
    test,
    all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
const CACHE_SLOT_BYTES: usize = CACHE_SLOT_SECTORS * SECTOR_BYTES;

#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const VIRTIO_BLK_T_IN: u32 = 0;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const VIRTIO_BLK_T_OUT: u32 = 1;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const VIRTIO_BLK_T_FLUSH: u32 = 4;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const VIRTIO_BLK_S_OK: u8 = 0;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const VIRTIO_BLK_S_UNSUPP: u8 = 2;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const VIRTQ_RING_SIZE: usize = 64;
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const BLK_POLL_SPINS: u32 = 80_000_000;

/// Single 8 KiB (16-sector) slot inside [`ReadAheadCache`].
#[cfg(any(
    test,
    all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[derive(Clone, Copy)]
struct CacheSlot {
    valid: bool,
    base_lba: u64,
    sector_count: usize,
    last_used: u64,
    data: [u8; CACHE_SLOT_BYTES],
}

#[cfg(any(
    test,
    all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
impl CacheSlot {
    const fn empty() -> Self {
        Self {
            valid: false,
            base_lba: 0,
            sector_count: 0,
            last_used: 0,
            data: [0u8; CACHE_SLOT_BYTES],
        }
    }
}

/// Coherent 64 KiB (8-slot × 8 KiB / 16-sector) LRU sector cache with write-through/invalidation.
#[cfg(any(
    test,
    all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
pub(crate) struct ReadAheadCache {
    clock: u64,
    slots: [CacheSlot; CACHE_SLOTS],
}

#[cfg(any(
    test,
    all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
impl ReadAheadCache {
    pub(crate) const fn new() -> Self {
        Self {
            clock: 0,
            slots: [CacheSlot::empty(); CACHE_SLOTS],
        }
    }

    #[cfg(all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline]
    pub(crate) fn invalidate_all(&mut self) {
        for slot in &mut self.slots {
            slot.valid = false;
        }
    }

    #[inline]
    pub(crate) fn lookup_sector(&mut self, lba: u64) -> Option<&[u8]> {
        for idx in 0..CACHE_SLOTS {
            let slot = &self.slots[idx];
            if slot.valid && lba >= slot.base_lba {
                let rel = lba - slot.base_lba;
                if rel < slot.sector_count as u64 {
                    self.clock = self.clock.wrapping_add(1);
                    self.slots[idx].last_used = self.clock;
                    let off = (rel as usize) * SECTOR_BYTES;
                    return Some(&self.slots[idx].data[off..off + SECTOR_BYTES]);
                }
            }
        }
        None
    }

    fn select_victim_slot(&mut self, base_lba: u64, sector_count: usize) -> usize {
        let new_end = base_lba.saturating_add(sector_count as u64);
        let mut free_idx: Option<usize> = None;
        let mut lru_idx = 0usize;
        let mut lru_tick = u64::MAX;

        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.valid {
                let slot_end = slot.base_lba.saturating_add(slot.sector_count as u64);
                if base_lba < slot_end && new_end > slot.base_lba {
                    slot.valid = false;
                }
            }
            if !slot.valid {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            } else if slot.last_used < lru_tick {
                lru_tick = slot.last_used;
                lru_idx = idx;
            }
        }
        let chosen = match free_idx {
            Some(idx) => idx,
            None => lru_idx,
        };
        self.slots[chosen].valid = false;
        chosen
    }

    #[cfg(all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline]
    pub(crate) fn alloc_slot_for_fill(&mut self, base_lba: u64, sector_count: usize) -> usize {
        self.select_victim_slot(base_lba, sector_count)
    }

    #[cfg(all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline]
    pub(crate) fn commit_slot(&mut self, idx: usize, base_lba: u64, sector_count: usize) {
        self.clock = self.clock.wrapping_add(1);
        let slot = &mut self.slots[idx];
        slot.base_lba = base_lba;
        slot.sector_count = sector_count;
        slot.last_used = self.clock;
        slot.valid = true;
    }

    pub(crate) fn write_through_or_invalidate(&mut self, lba: u64, src: &[u8]) {
        if src.is_empty() || !src.len().is_multiple_of(SECTOR_BYTES) {
            return;
        }
        let wr_sectors = (src.len() / SECTOR_BYTES) as u64;
        let wr_end = lba.saturating_add(wr_sectors);
        for slot in &mut self.slots {
            if !slot.valid {
                continue;
            }
            let cache_end = slot.base_lba.saturating_add(slot.sector_count as u64);
            if wr_end <= slot.base_lba || lba >= cache_end {
                continue;
            }
            if lba >= slot.base_lba && wr_end <= cache_end {
                let off = ((lba - slot.base_lba) as usize) * SECTOR_BYTES;
                slot.data[off..off + src.len()].copy_from_slice(src);
            } else {
                slot.valid = false;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn populate(&mut self, base_lba: u64, sectors: usize, bytes: &[u8]) {
        let n = sectors.min(CACHE_SLOT_SECTORS);
        let byte_len = n * SECTOR_BYTES;
        if bytes.len() < byte_len || n == 0 {
            return;
        }
        let idx = self.select_victim_slot(base_lba, n);
        self.clock = self.clock.wrapping_add(1);
        let slot = &mut self.slots[idx];
        slot.data[..byte_len].copy_from_slice(&bytes[..byte_len]);
        slot.base_lba = base_lba;
        slot.sector_count = n;
        slot.last_used = self.clock;
        slot.valid = true;
    }
}

#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod hw;

struct BlkDriverState {
    probed: bool,
    #[cfg(all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    cache: ReadAheadCache,
    #[cfg(all(
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    hw: Option<hw::BlkPciHw>,
}

impl BlkDriverState {
    const fn new() -> Self {
        Self {
            probed: false,
            #[cfg(all(
                target_os = "none",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            cache: ReadAheadCache::new(),
            #[cfg(all(
                target_os = "none",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            hw: None,
        }
    }
}

static BLK_LOCK: AtomicBool = AtomicBool::new(false);
static BLK_ACTIVE: AtomicBool = AtomicBool::new(false);
static mut BLK_STATE: BlkDriverState = BlkDriverState::new();

#[inline]
fn with_blk<R>(f: impl FnOnce(&mut BlkDriverState) -> R) -> R {
    while BLK_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        != Ok(false)
    {
        core::hint::spin_loop();
    }
    // SAFETY: Serialized exclusively by `BLK_LOCK`.
    let out = f(unsafe { crate::static_mut(&raw mut BLK_STATE) });
    BLK_LOCK.store(false, Ordering::Release);
    out
}

/// Probes and initializes the modern VirtIO 1.2 PCI `virtio-blk` device (`0x1AF4:0x1042`) once.
/// Returns `1` when active, `0` when absent.
#[no_mangle]
pub extern "C" fn hr_pci_blk_init() -> i64 {
    with_blk(|st| {
        if st.probed {
            return i64::from(BLK_ACTIVE.load(Ordering::Acquire));
        }
        st.probed = true;
        #[cfg(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        // SAFETY: Supervisor PCI probe with paging active.
        if let Some(dev) = unsafe { hw::probe_and_init() } {
            st.hw = Some(dev);
            BLK_ACTIVE.store(true, Ordering::Release);
            return 1;
        }
        0
    })
}

/// Returns `1` when a modern PCI `virtio-blk` device is initialized, `0` otherwise.
static BLK_READ_OPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BLK_WRITE_OPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BLK_READ_SECTORS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BLK_WRITE_SECTORS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BLK_CAPACITY_CACHE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BLK_EL0_OWNER_PID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(all(
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static BLK_EL0_RESET_COMMON_VA: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Physical MMIO regions of the discovered `virtio-blk-pci` device for `EL0t` handoff.
#[derive(Clone, Copy)]
pub(crate) struct El0BlkPhysCaps {
    pub(crate) common_pa: u64,
    pub(crate) common_len: u64,
    pub(crate) notify_pa: u64,
    pub(crate) notify_len: u64,
    pub(crate) notify_mult: u32,
    pub(crate) isr_pa: u64,
    pub(crate) isr_len: u64,
    pub(crate) dev_pa: u64,
    pub(crate) dev_len: u64,
    pub(crate) capacity_sectors: u64,
}

/// Returns `true` when an unprivileged `EL0t` driver currently owns `virtio-blk-pci` MMIO.
pub(crate) fn is_el0_owned() -> bool {
    BLK_EL0_OWNER_PID.load(Ordering::Acquire) != 0
}

/// Returns the PID owning `virtio-blk-pci` in `EL0t` (`0` if kernel boot shim still owns it).
pub(crate) fn el0_owner_pid() -> u64 {
    BLK_EL0_OWNER_PID.load(Ordering::Acquire)
}

/// Quiesces the boot-time EL1 `virtio-blk-pci` transport and hands exclusive MMIO ownership to `pid`.
pub(crate) fn claim_virtio_blk_mmio_for_el0(pid: u64) -> Option<El0BlkPhysCaps> {
    if pid == 0 {
        return None;
    }
    if hr_pci_blk_init() == 0 {
        return None;
    }
    with_blk(|st| {
        #[cfg(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let hw = st.hw.take()?;
            // SAFETY: Serialized by `BLK_LOCK`; resets VirtIO device cleanly before EL0t re-init.
            unsafe { hw::reset_device(&hw) };
            BLK_EL0_RESET_COMMON_VA.store(hw.common_va, Ordering::Release);
            st.cache.invalidate_all();
            BLK_EL0_OWNER_PID.store(pid, Ordering::Release);
            let p = hw.phys;
            Some(El0BlkPhysCaps {
                common_pa: p.common_pa,
                common_len: p.common_len,
                notify_pa: p.notify_pa,
                notify_len: p.notify_len,
                notify_mult: p.notify_mult,
                isr_pa: p.isr_pa,
                isr_len: p.isr_len,
                dev_pa: p.dev_pa,
                dev_len: p.dev_len,
                capacity_sectors: p.capacity_sectors,
            })
        }
        #[cfg(not(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _unused_st = st;
            None
        }
    })
}

/// Releases `EL0t` ownership of `virtio-blk-pci` when `pid` exits so future boots/processes can re-probe.
pub(crate) fn release_el0_owner_pid(pid: u64) {
    if pid != 0 && BLK_EL0_OWNER_PID.load(Ordering::Acquire) == pid {
        with_blk(|st| {
            #[cfg(all(
                target_os = "none",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            {
                let common_va = BLK_EL0_RESET_COMMON_VA.swap(0, Ordering::AcqRel);
                if common_va != 0 {
                    // SAFETY: Kernel-mapped Device-nGnRnE CommonCfg VA; quiesces hardware DMA
                    // before `cleanup_user_dma_pid` unpins and frees buddy frames.
                    unsafe { hw::reset_common_va(common_va) };
                }
            }
            BLK_EL0_OWNER_PID.store(0, Ordering::Release);
            BLK_ACTIVE.store(false, Ordering::Release);
            st.probed = false;
            #[cfg(all(
                target_os = "none",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            {
                st.cache.invalidate_all();
                st.hw = None;
            }
        });
    }
}

/// Returns `(active, capacity_sectors, read_ops, write_ops, read_sectors, write_sectors)`.
pub(crate) fn pci_blk_stats() -> (bool, u64, u64, u64, u64, u64) {
    let active = BLK_ACTIVE.load(Ordering::Acquire);
    (
        active,
        BLK_CAPACITY_CACHE.load(Ordering::Acquire),
        BLK_READ_OPS.load(Ordering::Relaxed),
        BLK_WRITE_OPS.load(Ordering::Relaxed),
        BLK_READ_SECTORS.load(Ordering::Relaxed),
        BLK_WRITE_SECTORS.load(Ordering::Relaxed),
    )
}

#[no_mangle]
pub extern "C" fn hr_pci_blk_is_active() -> i64 {
    if BLK_ACTIVE.load(Ordering::Acquire) {
        return 1;
    }
    hr_pci_blk_init()
}

/// Reads `count` 512-byte sectors starting at `lba` into `dst_addr`, leveraging a 64 KiB
/// (128-sector) read-ahead track cache so sequential single-sector ExFAT reads run at RAM speed.
///
/// # Safety
/// `dst_addr` must point to at least `count * 512` writable bytes (kernel `MEM_*` addresses are
/// translated automatically).
#[no_mangle]
pub unsafe extern "C" fn hr_pci_blk_read_sectors(lba: i64, count: i64, dst_addr: i64) -> i64 {
    if lba < 0 || count <= 0 || dst_addr == 0 {
        return -EINVAL;
    }
    if hr_pci_blk_is_active() == 0 {
        return -EIO;
    }
    let dst_base = crate::hw_io::translate_addr(dst_addr) as *mut u8;
    let total_sectors = count as usize;

    with_blk(|st| {
        #[cfg(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            if total_sectors == 1 {
                if let Some(hit) = st.cache.lookup_sector(lba as u64) {
                    core::ptr::copy_nonoverlapping(hit.as_ptr(), dst_base, SECTOR_BYTES);
                    BLK_READ_OPS.fetch_add(1, Ordering::Relaxed);
                    BLK_READ_SECTORS.fetch_add(1, Ordering::Relaxed);
                    return 0;
                }
                let Some(dev) = st.hw.as_mut() else {
                    return -EIO;
                };
                let start_lba = lba as u64;
                if start_lba >= dev.capacity_sectors {
                    return -EINVAL;
                }
                let aligned_base = start_lba & !(CACHE_SLOT_SECTORS as u64 - 1);
                let avail =
                    (dev.capacity_sectors - aligned_base).min(CACHE_SLOT_SECTORS as u64) as usize;
                let byte_len = avail * SECTOR_BYTES;
                let slot_idx = st.cache.alloc_slot_for_fill(aligned_base, avail);
                if let Err(e) = hw::submit_read(
                    dev,
                    aligned_base,
                    byte_len,
                    &mut st.cache.slots[slot_idx].data[..byte_len],
                ) {
                    return e;
                }
                st.cache.commit_slot(slot_idx, aligned_base, avail);
                let sec_off = ((start_lba - aligned_base) as usize) * SECTOR_BYTES;
                core::ptr::copy_nonoverlapping(
                    st.cache.slots[slot_idx].data.as_ptr().add(sec_off),
                    dst_base,
                    SECTOR_BYTES,
                );
                BLK_READ_OPS.fetch_add(1, Ordering::Relaxed);
                BLK_READ_SECTORS.fetch_add(1, Ordering::Relaxed);
                #[cfg(all(target_os = "none", target_arch = "aarch64"))]
                crate::virtio_vsock::poll_and_tick_desktop();
                return 0;
            }

            let Some(dev) = st.hw.as_mut() else {
                return -EIO;
            };
            let start_lba = lba as u64;
            if start_lba
                .checked_add(total_sectors as u64)
                .is_none_or(|end| end > dev.capacity_sectors)
            {
                return -EINVAL;
            }
            let mut done = 0usize;
            while done < total_sectors {
                let cur_lba = start_lba + (done as u64);
                let chunk = (total_sectors - done).min(READAHEAD_SECTORS);
                let byte_len = chunk * SECTOR_BYTES;
                let out_slice =
                    core::slice::from_raw_parts_mut(dst_base.add(done * SECTOR_BYTES), byte_len);
                if let Err(e) = hw::submit_read(dev, cur_lba, byte_len, out_slice) {
                    return e;
                }
                done += chunk;
            }
            BLK_READ_OPS.fetch_add(1, Ordering::Relaxed);
            BLK_READ_SECTORS.fetch_add(total_sectors as u64, Ordering::Relaxed);
            0
        }
        #[cfg(not(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            if !st.probed || dst_base.is_null() || total_sectors == 0 {
                return -EINVAL;
            }
            -EIO
        }
    })
}

/// Writes `count` 512-byte sectors starting at `lba` from `src_addr`, maintaining full coherence
/// with the 64 KiB read-ahead cache.
///
/// # Safety
/// `src_addr` must point to at least `count * 512` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_pci_blk_write_sectors(lba: i64, count: i64, src_addr: i64) -> i64 {
    if lba < 0 || count <= 0 || src_addr == 0 {
        return -EINVAL;
    }
    if hr_pci_blk_is_active() == 0 {
        return -EIO;
    }
    let src_base = crate::hw_io::translate_addr(src_addr) as *const u8;
    let total_sectors = count as usize;

    with_blk(|st| {
        #[cfg(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let Some(dev) = st.hw.as_mut() else {
                return -EIO;
            };
            let start_lba = lba as u64;
            if start_lba
                .checked_add(total_sectors as u64)
                .is_none_or(|end| end > dev.capacity_sectors)
            {
                return -EINVAL;
            }
            let mut done = 0usize;
            while done < total_sectors {
                let cur_lba = start_lba + (done as u64);
                let chunk = (total_sectors - done).min(READAHEAD_SECTORS);
                let byte_len = chunk * SECTOR_BYTES;
                let in_slice =
                    core::slice::from_raw_parts(src_base.add(done * SECTOR_BYTES), byte_len);
                if let Err(e) = hw::submit_write(dev, cur_lba, byte_len, in_slice) {
                    st.cache.invalidate_all();
                    return e;
                }
                st.cache.write_through_or_invalidate(cur_lba, in_slice);
                done += chunk;
            }
            BLK_WRITE_OPS.fetch_add(1, Ordering::Relaxed);
            BLK_WRITE_SECTORS.fetch_add(total_sectors as u64, Ordering::Relaxed);
            0
        }
        #[cfg(not(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            if !st.probed || src_base.is_null() || total_sectors == 0 {
                return -EINVAL;
            }
            -EIO
        }
    })
}

/// Flushes volatile write caches on the active `virtio-blk` PCI device (`VIRTIO_BLK_T_FLUSH`).
#[no_mangle]
pub extern "C" fn hr_pci_blk_flush() -> i64 {
    if hr_pci_blk_is_active() == 0 {
        return -EIO;
    }
    with_blk(|st| {
        #[cfg(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let Some(dev) = st.hw.as_mut() else {
                return -EIO;
            };
            // SAFETY: Serialized by `BLK_LOCK`, valid initialized device state.
            match unsafe { hw::submit_flush(dev) } {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        #[cfg(not(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            if !st.probed {
                return -EIO;
            }
            0
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_readahead_cache_hit_miss_and_write_coherence() {
        let mut cache = alloc::boxed::Box::new(ReadAheadCache::new());
        assert!(cache.lookup_sector(100).is_none());

        let mut track = alloc::vec![0u8; 4 * SECTOR_BYTES];
        for s in 0..4usize {
            track[s * SECTOR_BYTES..(s + 1) * SECTOR_BYTES].fill((s + 1) as u8);
        }
        cache.populate(100, 4, &track);

        assert!(cache.lookup_sector(99).is_none());
        assert_eq!(cache.lookup_sector(100).unwrap()[0], 1);
        assert_eq!(cache.lookup_sector(102).unwrap()[511], 3);
        assert_eq!(cache.lookup_sector(103).unwrap()[0], 4);
        assert!(cache.lookup_sector(104).is_none());

        // Write-through inside cached span updates in place without dropping the remaining sectors.
        let updated = [0xAAu8; SECTOR_BYTES];
        cache.write_through_or_invalidate(101, &updated);
        assert_eq!(cache.lookup_sector(101).unwrap()[0], 0xAA);
        assert_eq!(cache.lookup_sector(102).unwrap()[0], 3);

        // Partial overlap across the end boundary invalidates cleanly to prevent stale reads.
        let cross = [0xBBu8; 2 * SECTOR_BYTES];
        cache.write_through_or_invalidate(103, &cross);
        assert!(cache.lookup_sector(100).is_none());
    }

    #[test]
    fn test_readahead_cache_8slot_lru_avoids_thrashing_and_evicts_oldest() {
        let mut cache = alloc::boxed::Box::new(ReadAheadCache::new());
        let mut buf = alloc::vec![0u8; CACHE_SLOT_SECTORS * SECTOR_BYTES];
        // Populate 8 distinct regions (simulating alternating FAT, bitmap, dir, and data reads).
        for region in 0..CACHE_SLOTS {
            let base = (region as u64) * 256;
            buf.fill((region + 1) as u8);
            cache.populate(base, CACHE_SLOT_SECTORS, &buf);
        }
        // All 8 regions hit concurrently; touch region 0 so region 1 becomes the LRU victim.
        for region in 0..CACHE_SLOTS {
            let base = (region as u64) * 256;
            assert_eq!(
                cache.lookup_sector(base + 3).unwrap()[0],
                (region + 1) as u8
            );
        }
        assert_eq!(cache.lookup_sector(0).unwrap()[0], 1);

        // Inserting a 9th region evicts strictly region 1 (least recently used), keeping region 0 and 2..8.
        buf.fill(0x99);
        cache.populate(4096, CACHE_SLOT_SECTORS, &buf);
        assert!(cache.lookup_sector(256).is_none());
        assert_eq!(cache.lookup_sector(0).unwrap()[0], 1);
        assert_eq!(cache.lookup_sector(512).unwrap()[0], 3);
        assert_eq!(cache.lookup_sector(4096).unwrap()[0], 0x99);
    }
}
