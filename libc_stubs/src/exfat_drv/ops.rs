//! Unprivileged `EL0t` / Ring-3 ExFAT driver singleton backed by `HROS_SYS_BLK_OP`
//! (`0x1011`), live microkernel driver telemetry (`HROS_SYS_DRV_INFO`, `0x1012`),
//! and host `mkfs.exfat` + `fsck.exfat -n` integration tests.

use alloc::string::String;
use alloc::vec::Vec;
#[cfg(all(not(test), feature = "servo_user"))]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering};

use libhr_common::syscall::Ring3DriverEntry;
#[cfg(all(not(test), feature = "servo_user"))]
use libhr_common::syscall::{Ring3BlkInfo, MAX_RING3_BLK_SECTORS, MAX_RING3_DRIVER_ENTRIES};

#[cfg(all(not(test), feature = "servo_user"))]
use super::virtio_blk_el0::{el0_blk_stats, El0VirtioBlk};
use super::ExfatDirEntry;
#[cfg(not(all(not(test), feature = "servo_user")))]
use super::ERR_ENOSYS;
#[cfg(all(not(test), feature = "servo_user"))]
use super::{BlockDevice, ExfatDriver, ERR_EINVAL, ERR_IO, SECTOR_BYTES};

#[cfg(all(not(test), feature = "servo_user"))]
enum El0BlockBackend {
    DirectMmio(El0VirtioBlk),
    Syscall(SyscallBlockDevice),
}

#[cfg(all(not(test), feature = "servo_user"))]
impl BlockDevice for El0BlockBackend {
    fn capacity_sectors(&self) -> u64 {
        match self {
            Self::DirectMmio(d) => d.capacity_sectors(),
            Self::Syscall(s) => s.capacity_sectors(),
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64> {
        match self {
            Self::DirectMmio(d) => d.read_sectors(lba, dst),
            Self::Syscall(s) => s.read_sectors(lba, dst),
        }
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), i64> {
        match self {
            Self::DirectMmio(d) => d.write_sectors(lba, src),
            Self::Syscall(s) => s.write_sectors(lba, src),
        }
    }

    fn flush(&mut self) -> Result<(), i64> {
        match self {
            Self::DirectMmio(d) => d.flush(),
            Self::Syscall(s) => s.flush(),
        }
    }
}

/// Summary metadata for the mounted ExFAT volume.
#[derive(Debug, Clone)]
pub struct ExfatVolumeSummary {
    pub label: String,
    pub serial: u32,
    pub bytes_per_sector: usize,
    pub bytes_per_cluster: usize,
    pub total_clusters: u32,
    pub free_clusters: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub capacity_sectors: u64,
}

#[cfg(all(not(test), feature = "servo_user"))]
static DRV_LOCK: AtomicBool = AtomicBool::new(false);
static EXFAT_DRV_OPS: AtomicU64 = AtomicU64::new(0);
static EXFAT_DRV_BYTES: AtomicU64 = AtomicU64::new(0);

#[cfg(all(not(test), feature = "servo_user"))]
static mut EL0_DRIVER: Option<ExfatDriver<El0BlockBackend>> = None;

#[cfg(all(not(test), feature = "servo_user"))]
extern "C" {
    fn hr_blk_info(out_info: *mut Ring3BlkInfo) -> i64;
    fn hr_blk_read_sectors(lba: u64, sector_count: u32, dst: *mut u8) -> i64;
    fn hr_blk_write_sectors(lba: u64, sector_count: u32, src: *const u8) -> i64;
    fn hr_blk_flush() -> i64;
    fn hr_drv_list(out_entries: *mut Ring3DriverEntry, max_entries: usize) -> i64;
}

/// Userspace `BlockDevice` adapter issuing capability-gated `HROS_SYS_BLK_OP` syscalls.
#[cfg(all(not(test), feature = "servo_user"))]
pub struct SyscallBlockDevice {
    capacity_sectors: u64,
}

#[cfg(all(not(test), feature = "servo_user"))]
impl SyscallBlockDevice {
    pub fn probe() -> Result<Self, i64> {
        let mut info = Ring3BlkInfo::default();
        // SAFETY: `info` points to a valid stack `Ring3BlkInfo` buffer copied by `HROS_SYS_BLK_OP`.
        let rc = unsafe { hr_blk_info(&raw mut info) };
        if rc < 0 {
            return Err(rc);
        }
        if info.sector_bytes as usize != SECTOR_BYTES || info.capacity_sectors == 0 {
            return Err(ERR_IO);
        }
        Ok(Self {
            capacity_sectors: info.capacity_sectors,
        })
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
impl BlockDevice for SyscallBlockDevice {
    fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64> {
        if dst.is_empty() || (dst.len() % SECTOR_BYTES) != 0 {
            return Err(ERR_EINVAL);
        }
        let total = dst.len() / SECTOR_BYTES;
        if lba
            .checked_add(total as u64)
            .is_none_or(|end| end > self.capacity_sectors)
        {
            return Err(ERR_EINVAL);
        }
        let mut done = 0usize;
        while done < total {
            let chunk = (total - done).min(MAX_RING3_BLK_SECTORS);
            let off = done * SECTOR_BYTES;
            // SAFETY: `dst[off..off + chunk * SECTOR_BYTES]` is writable for `chunk` sectors.
            let rc = unsafe {
                hr_blk_read_sectors(lba + done as u64, chunk as u32, dst.as_mut_ptr().add(off))
            };
            if rc < 0 {
                return Err(rc);
            }
            if rc != chunk as i64 {
                return Err(ERR_IO);
            }
            done += chunk;
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), i64> {
        if src.is_empty() || (src.len() % SECTOR_BYTES) != 0 {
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
            let chunk = (total - done).min(MAX_RING3_BLK_SECTORS);
            let off = done * SECTOR_BYTES;
            // SAFETY: `src[off..off + chunk * SECTOR_BYTES]` is readable for `chunk` sectors.
            let rc = unsafe {
                hr_blk_write_sectors(lba + done as u64, chunk as u32, src.as_ptr().add(off))
            };
            if rc < 0 {
                return Err(rc);
            }
            if rc != chunk as i64 {
                return Err(ERR_IO);
            }
            done += chunk;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i64> {
        // SAFETY: `hr_blk_flush` takes no pointers and forwards `BLK_OP_FLUSH`.
        let rc = unsafe { hr_blk_flush() };
        if rc < 0 {
            Err(rc)
        } else {
            Ok(())
        }
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
struct DrvLockGuard;

#[cfg(all(not(test), feature = "servo_user"))]
impl Drop for DrvLockGuard {
    fn drop(&mut self) {
        DRV_LOCK.store(false, Ordering::Release);
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
fn with_el0_driver<R>(
    f: impl FnOnce(&mut ExfatDriver<El0BlockBackend>) -> Result<R, i64>,
) -> Result<R, i64> {
    while DRV_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        != Ok(false)
    {
        // SAFETY: Yield cooperatively to avoid starving a green thread holding `DRV_LOCK`.
        unsafe { crate::pthread::schedule() };
        core::hint::spin_loop();
    }
    let _guard = DrvLockGuard;
    // SAFETY: Serialized exclusively by `DRV_LOCK`.
    let slot = unsafe { crate::static_mut(&raw mut EL0_DRIVER) };
    if slot.is_none() {
        let (dev, mount_log): (El0BlockBackend, &[u8]) = match El0VirtioBlk::probe() {
            Ok(mmio_blk) => (
                El0BlockBackend::DirectMmio(mmio_blk),
                b"[exfat_drv] EL0t ExFAT mounted over EL0t virtio-blk",
            ),
            Err(_mmio_err) => match SyscallBlockDevice::probe() {
                Ok(d) => (
                    El0BlockBackend::Syscall(d),
                    b"[exfat_drv] EL0t ExFAT mounted over HROS_SYS_BLK_OP",
                ),
                Err(rc) => {
                    crate::serial_log(b"[exfat_drv] HROS_SYS_BLK_OP probe failed");
                    return Err(rc);
                }
            },
        };
        let drv = match ExfatDriver::mount(dev) {
            Ok(m) => m,
            Err(rc) => {
                crate::serial_log(b"[exfat_drv] EL0t ExFAT mount failed");
                return Err(rc);
            }
        };
        crate::serial_log(mount_log);
        *slot = Some(drv);
    }
    let Some(drv) = slot.as_mut() else {
        return Err(ERR_IO);
    };
    f(drv)
}

/// Returns `(exfat_driver_ops, exfat_driver_bytes)` executed in unprivileged userspace.
pub fn el0_exfat_stats() -> (u64, u64) {
    (
        EXFAT_DRV_OPS.load(Ordering::Relaxed),
        EXFAT_DRV_BYTES.load(Ordering::Relaxed),
    )
}

/// Lists directory entries inside `dir_path` (`""` or `"/"` for root) via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_list_dir(dir_path: &str) -> Result<Vec<ExfatDirEntry>, i64> {
    let out = with_el0_driver(|drv| drv.readdir(dir_path))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    Ok(out)
}

/// Lists directory entries inside `_dir_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_list_dir(_dir_path: &str) -> Result<Vec<ExfatDirEntry>, i64> {
    Err(ERR_ENOSYS)
}

/// Returns metadata for `path` via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_stat(path: &str) -> Result<ExfatDirEntry, i64> {
    let out = with_el0_driver(|drv| drv.stat(path))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    Ok(out)
}

/// Returns metadata for `_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_stat(_path: &str) -> Result<ExfatDirEntry, i64> {
    Err(ERR_ENOSYS)
}

/// Reads `path` (up to `max_bytes`) via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_read_file(path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
    let out = with_el0_driver(|drv| drv.read_file(path, max_bytes))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    EXFAT_DRV_BYTES.fetch_add(out.len() as u64, Ordering::Relaxed);
    Ok(out)
}

/// Reads `_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_read_file(_path: &str, _max_bytes: usize) -> Result<Vec<u8>, i64> {
    Err(ERR_ENOSYS)
}

/// Creates or overwrites `path` with `data` via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_write_file(path: &str, data: &[u8]) -> Result<usize, i64> {
    let n = with_el0_driver(|drv| drv.write_file(path, data))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    EXFAT_DRV_BYTES.fetch_add(n as u64, Ordering::Relaxed);
    Ok(n)
}

/// Creates or overwrites `_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_write_file(_path: &str, _data: &[u8]) -> Result<usize, i64> {
    Err(ERR_ENOSYS)
}

/// Creates a subdirectory at `path` via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_mkdir(path: &str) -> Result<(), i64> {
    with_el0_driver(|drv| drv.mkdir(path))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Creates a subdirectory at `_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_mkdir(_path: &str) -> Result<(), i64> {
    Err(ERR_ENOSYS)
}

/// Deletes a regular file or empty directory at `path` via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_delete(path: &str) -> Result<(), i64> {
    with_el0_driver(|drv| drv.delete(path))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Deletes `_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_delete(_path: &str) -> Result<(), i64> {
    Err(ERR_ENOSYS)
}

/// Renames or moves a file or directory across directories via the `EL0t` ExFAT driver.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_rename(from_path: &str, to_path: &str) -> Result<(), i64> {
    with_el0_driver(|drv| drv.rename(from_path, to_path))?;
    EXFAT_DRV_OPS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Renames `_from_path` to `_to_path` (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_rename(_from_path: &str, _to_path: &str) -> Result<(), i64> {
    Err(ERR_ENOSYS)
}

/// Returns geometry and free-space summary for the mounted ExFAT volume.
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_exfat_volume_info() -> Result<ExfatVolumeSummary, i64> {
    with_el0_driver(|drv| {
        let g = drv.geometry();
        let free_cl = drv.free_clusters();
        let bpc = g.bytes_per_cluster as u64;
        Ok(ExfatVolumeSummary {
            label: g.volume_label.clone(),
            serial: g.volume_serial,
            bytes_per_sector: g.bytes_per_sector,
            bytes_per_cluster: g.bytes_per_cluster,
            total_clusters: g.cluster_count,
            free_clusters: free_cl,
            total_bytes: u64::from(g.cluster_count).saturating_mul(bpc),
            free_bytes: u64::from(free_cl).saturating_mul(bpc),
            capacity_sectors: drv.block_device().capacity_sectors(),
        })
    })
}

/// Returns geometry summary (returns `ERR_ENOSYS` outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_exfat_volume_info() -> Result<ExfatVolumeSummary, i64> {
    Err(ERR_ENOSYS)
}

/// Queries live microkernel driver telemetry via `HROS_SYS_DRV_INFO` (`0x1012`).
#[cfg(all(not(test), feature = "servo_user"))]
pub fn el0_query_drivers() -> Vec<Ring3DriverEntry> {
    let mut buf = [Ring3DriverEntry::default(); MAX_RING3_DRIVER_ENTRIES];
    // SAFETY: `buf` is a writable array of `MAX_RING3_DRIVER_ENTRIES` `Ring3DriverEntry` structs.
    let rc = unsafe { hr_drv_list(buf.as_mut_ptr(), MAX_RING3_DRIVER_ENTRIES) };
    if rc <= 0 {
        return Vec::new();
    }
    let n = (rc as usize).min(MAX_RING3_DRIVER_ENTRIES);
    let (fs_ops, fs_bytes) = el0_exfat_stats();
    let (blk_el0_ops, blk_el0_bytes) = el0_blk_stats();
    for entry in &mut buf[..n] {
        if entry.name.starts_with(b"exfat_drv\0") {
            entry.ops_count = fs_ops;
            entry.bytes_count = fs_bytes;
        } else if entry.name.starts_with(b"blk_drv\0") && blk_el0_ops > 0 {
            entry.ops_count = entry.ops_count.saturating_add(blk_el0_ops);
            entry.bytes_count = entry.bytes_count.saturating_add(blk_el0_bytes);
        }
    }
    buf[..n].to_vec()
}

/// Queries live microkernel driver telemetry (empty outside `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user")))]
pub fn el0_query_drivers() -> Vec<Ring3DriverEntry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::super::{
        compute_entry_set_checksum, split_safe_exfat_path, write_u16_le, write_u32_le,
        write_u64_le, BlockDevice, ExfatDriver, DIR_ENTRY_BYTES, ENTRY_TYPE_BITMAP,
        ENTRY_TYPE_STREAM, ERR_EEXIST, ERR_EINVAL, ERR_EISDIR, ERR_ENOENT, ERR_ENOSPC,
        ERR_ENOTEMPTY, ERR_IO, FIRST_DATA_CLUSTER, SECTOR_BYTES, STREAM_FLAG_NO_FAT_CHAIN,
    };
    use std::path::Path;
    use std::process::Command;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    struct MemBlockDevice {
        data: Vec<u8>,
        flushes: usize,
    }

    impl BlockDevice for MemBlockDevice {
        fn capacity_sectors(&self) -> u64 {
            (self.data.len() / SECTOR_BYTES) as u64
        }

        fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64> {
            let start = (lba as usize) * SECTOR_BYTES;
            let end = start + dst.len();
            if end > self.data.len() || !dst.len().is_multiple_of(SECTOR_BYTES) {
                return Err(ERR_EINVAL);
            }
            dst.copy_from_slice(&self.data[start..end]);
            Ok(())
        }

        fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), i64> {
            let start = (lba as usize) * SECTOR_BYTES;
            let end = start + src.len();
            if end > self.data.len() || !src.len().is_multiple_of(SECTOR_BYTES) {
                return Err(ERR_EINVAL);
            }
            self.data[start..end].copy_from_slice(src);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), i64> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn test_split_safe_exfat_path_rejects_traversal_and_invalid_chars() {
        assert_eq!(split_safe_exfat_path("").unwrap(), Vec::<&str>::new());
        assert_eq!(split_safe_exfat_path("/").unwrap(), Vec::<&str>::new());
        assert_eq!(
            split_safe_exfat_path("/projects/demo/hello.hr").unwrap(),
            std::vec!["projects", "demo", "hello.hr"]
        );
        assert_eq!(split_safe_exfat_path("../secret"), Err(ERR_EINVAL));
        assert_eq!(split_safe_exfat_path("a/../b"), Err(ERR_EINVAL));
        assert_eq!(split_safe_exfat_path("a\\b"), Err(ERR_EINVAL));
        assert_eq!(split_safe_exfat_path("bad:name.hr"), Err(ERR_EINVAL));
        assert_eq!(split_safe_exfat_path("trailing."), Err(ERR_EINVAL));
        assert_eq!(split_safe_exfat_path("trailing "), Err(ERR_EINVAL));
        let too_long = "a".repeat(256);
        assert_eq!(split_safe_exfat_path(&too_long), Err(ERR_EINVAL));
    }

    #[test]
    fn test_exfat_driver_full_hierarchy_passes_fsck_exfat() {
        let mkfs = "/usr/sbin/mkfs.exfat";
        let fsck = "/usr/sbin/fsck.exfat";
        assert!(
            Path::new(mkfs).exists() && Path::new(fsck).exists(),
            "exfatprogs ({mkfs}, {fsck}) required for ExFAT host certification"
        );
        let img_path = std::env::temp_dir().join(std::format!(
            "hros_el0_exfat_test_{}.img",
            std::process::id()
        ));
        let img_bytes = vec![0u8; 8 * 1024 * 1024];
        std::fs::write(&img_path, &img_bytes).expect("create temp exfat image");

        let mk_status = Command::new(mkfs)
            .args(["-c", "32768", "-L", "HROSTEST"])
            .arg(&img_path)
            .output()
            .expect("run mkfs.exfat");
        assert!(
            mk_status.status.success(),
            "mkfs.exfat failed: {}",
            String::from_utf8_lossy(&mk_status.stderr)
        );

        let raw = std::fs::read(&img_path).expect("read formatted image");
        let dev = MemBlockDevice {
            data: raw,
            flushes: 0,
        };
        let mut drv = ExfatDriver::mount(dev).expect("mount exfat");
        assert_eq!(drv.geometry().volume_label, "HROSTEST");
        assert_eq!(drv.geometry().bytes_per_cluster, 32768);
        let initial_free = drv.free_clusters();

        // 1. Nested directories
        drv.mkdir("projects").expect("mkdir projects");
        assert_eq!(drv.mkdir("PROJECTS"), Err(ERR_EEXIST));
        drv.mkdir("projects/sub").expect("mkdir projects/sub");

        // 2. Long UTF-16LE filename (> 40 chars) + Unicode
        let long_name = "projects/sub/this_is_a_very_long_exfat_filename_über_test_0123456789.hr";
        let payload_small = b"let x = 42;\n".to_vec();
        assert_eq!(
            drv.write_file(long_name, &payload_small)
                .expect("write small"),
            payload_small.len()
        );
        assert_eq!(
            drv.read_file(long_name, 1024 * 1024).expect("read small"),
            payload_small
        );

        // 3. Overwrite grow across multiple 32 KiB clusters (> 96 KiB)
        let payload_big: Vec<u8> = (0..100_000usize).map(|i| (i * 31 + 7) as u8).collect();
        drv.write_file(long_name, &payload_big).expect("grow file");
        assert_eq!(
            drv.read_file(long_name, 1024 * 1024).expect("read big"),
            payload_big
        );

        // 4. Overwrite shrink + verify cluster reclamation
        let payload_shrunk = b"shrunk!".to_vec();
        drv.write_file(long_name, &payload_shrunk)
            .expect("shrink file");
        assert_eq!(
            drv.read_file(long_name, 1024 * 1024).expect("read shrunk"),
            payload_shrunk
        );

        // 5. Zero-byte file
        drv.write_file("projects/empty.txt", b"")
            .expect("write zero-byte file");
        assert_eq!(
            drv.read_file("projects/empty.txt", 1024)
                .expect("read empty"),
            Vec::<u8>::new()
        );
        assert_eq!(drv.stat("projects/empty.txt").expect("stat empty").size, 0);

        // 6. Case-only rename & cross-directory move without copying
        drv.rename("projects/empty.txt", "projects/EMPTY.txt")
            .expect("case-only rename");
        assert_eq!(
            drv.stat("projects/empty.txt").expect("ci stat").name,
            "EMPTY.txt"
        );
        drv.rename(long_name, "projects/moved_long_name_for_persistence.hr")
            .expect("cross-dir rename");
        assert_eq!(drv.stat(long_name), Err(ERR_ENOENT));
        assert_eq!(
            drv.read_file("projects/moved_long_name_for_persistence.hr", 1024)
                .expect("read moved"),
            payload_shrunk
        );

        // 7. Reject moving directory into its own subtree and deleting non-empty dir
        assert_eq!(drv.rename("projects", "projects/sub/loop"), Err(ERR_EINVAL));
        assert_eq!(drv.delete("projects"), Err(ERR_ENOTEMPTY));
        assert_eq!(drv.write_file("projects", b"nope"), Err(ERR_EISDIR));

        // 8. Delete empty subdir + verify readdir
        drv.delete("projects/sub").expect("delete empty subdir");
        let listing = drv.readdir("projects").expect("readdir projects");
        assert_eq!(listing.len(), 2);

        // 9. Keep a nested dir + file on disk and verify with real fsck.exfat -n
        drv.mkdir("projects/demo").expect("mkdir demo");
        drv.write_file("projects/demo/hello.hr", b"fn main() { print(\"hi\"); }\n")
            .expect("write hello.hr");
        assert!(drv.free_clusters() < initial_free);
        assert!(drv.block_device().flushes > 0);

        // Remount from raw bytes to confirm cold-boot persistence
        let persisted_bytes = drv.block_device().data.clone();
        std::fs::write(&img_path, &persisted_bytes).expect("flush image to disk");

        let fsck_out = Command::new(fsck)
            .args(["-n"])
            .arg(&img_path)
            .output()
            .expect("run fsck.exfat -n");
        std::fs::remove_file(&img_path).expect("remove temp exfat image");
        assert!(
            fsck_out.status.success(),
            "fsck.exfat -n failed!\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&fsck_out.stdout),
            String::from_utf8_lossy(&fsck_out.stderr)
        );

        let mut remounted = ExfatDriver::mount(MemBlockDevice {
            data: persisted_bytes,
            flushes: 0,
        })
        .expect("remount exfat");
        assert_eq!(
            remounted
                .read_file("projects/demo/hello.hr", 1024)
                .expect("read after remount"),
            b"fn main() { print(\"hi\"); }\n"
        );
    }

    fn format_temp_exfat(tag: &str, size_bytes: usize, cluster_bytes: usize) -> Vec<u8> {
        let mkfs = "/usr/sbin/mkfs.exfat";
        let fsck = "/usr/sbin/fsck.exfat";
        assert!(
            Path::new(mkfs).exists() && Path::new(fsck).exists(),
            "exfatprogs ({mkfs}, {fsck}) required for ExFAT host certification"
        );
        let img_path = std::env::temp_dir().join(std::format!(
            "hros_el0_exfat_{}_{}.img",
            tag,
            std::process::id()
        ));
        std::fs::write(&img_path, vec![0u8; size_bytes]).expect("create temp exfat image");
        let cluster_arg = std::format!("{cluster_bytes}");
        let out = Command::new(mkfs)
            .args(["-c", &cluster_arg, "-L", "HROSTEST"])
            .arg(&img_path)
            .output()
            .expect("run mkfs.exfat");
        let raw = std::fs::read(&img_path).expect("read formatted image");
        std::fs::remove_file(&img_path).expect("remove temp exfat image");
        assert!(
            out.status.success(),
            "mkfs.exfat -c {cluster_bytes} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        raw
    }

    fn assert_fsck_clean(tag: &str, raw: &[u8]) {
        let img_path = std::env::temp_dir().join(std::format!(
            "hros_el0_fsck_{}_{}.img",
            tag,
            std::process::id()
        ));
        std::fs::write(&img_path, raw).expect("write fsck image");
        let out = Command::new("/usr/sbin/fsck.exfat")
            .args(["-n"])
            .arg(&img_path)
            .output()
            .expect("run fsck.exfat -n");
        std::fs::remove_file(&img_path).expect("remove fsck image");
        assert!(
            out.status.success(),
            "fsck.exfat -n ({tag}) failed!\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_exfat_dir_expansion_across_end_marker_and_enospc_rollback() {
        let raw = format_temp_exfat("dir4k", 4 * 1024 * 1024, 4096);
        let mut drv = ExfatDriver::mount(MemBlockDevice {
            data: raw,
            flushes: 0,
        })
        .expect("mount 4k exfat");

        // 4 KiB cluster = 128 slots; 42 x 3-slot files occupy 126 slots leaving 2 trailing 0x00
        // slots. Adding file 43 & 44 must write starting at slot 126 (no stranded 0x00 marker).
        drv.mkdir("many").expect("mkdir many");
        for i in 0..45usize {
            let p = std::format!("many/f{i:02}.txt");
            let body = std::format!("payload-{i:02}");
            drv.write_file(&p, body.as_bytes()).expect("write many");
        }
        assert_eq!(drv.readdir("many").expect("readdir many").len(), 45);
        for i in 0..45usize {
            let p = std::format!("many/f{i:02}.txt");
            let expected = std::format!("payload-{i:02}");
            assert_eq!(
                drv.read_file(&p, 1024).expect("read many"),
                expected.as_bytes()
            );
        }

        // Fill a fresh subdirectory to 126 slots (2 free 0x00 slots) and consume all but 1 free
        // cluster so mkdir/write_file hits ENOSPC when extending the parent directory.
        drv.mkdir("tight").expect("mkdir tight");
        for i in 0..42usize {
            let p = std::format!("tight/t{i:02}.txt");
            drv.write_file(&p, b"").expect("write zero-byte tight");
        }
        let free_before_fill = drv.free_clusters();
        assert!(free_before_fill >= 2);
        let hog = vec![0x5Au8; (free_before_fill as usize - 1) * 4096];
        drv.write_file("hog.bin", &hog)
            .expect("consume free clusters");
        assert_eq!(drv.free_clusters(), 1);
        assert_eq!(drv.mkdir("tight/overflow_dir"), Err(ERR_ENOSPC));
        assert_eq!(drv.free_clusters(), 1, "mkdir leaked cluster on ENOSPC");
        assert_eq!(
            drv.write_file("tight/overflow.bin", &[0xAB; 128]),
            Err(ERR_ENOSPC)
        );
        assert_eq!(
            drv.free_clusters(),
            1,
            "write_file leaked cluster on ENOSPC"
        );
        assert_fsck_clean("dir4k", &drv.block_device().data);
    }

    #[test]
    fn test_exfat_512b_cluster_255_char_name_and_nofatchain_and_corrupt_bounds() {
        let raw = format_temp_exfat("c512", 4 * 1024 * 1024, 512);
        let mut drv = ExfatDriver::mount(MemBlockDevice {
            data: raw.clone(),
            flushes: 0,
        })
        .expect("mount 512b exfat");
        assert_eq!(drv.geometry().bytes_per_cluster, 512);

        // Verify non-ASCII case-only rename preserves file contents and resolves same entry slot.
        drv.write_file("über.txt", b"umlaut-ok")
            .expect("write non-ascii");
        let s_lo = drv.stat("über.txt").expect("stat lower");
        let s_hi = drv.stat("ÜBER.txt").expect("stat upper");
        assert_eq!(s_lo.entry_dir_cluster, s_hi.entry_dir_cluster);
        assert_eq!(s_lo.entry_byte_offset, s_hi.entry_byte_offset);
        drv.rename("über.txt", "ÜBER.txt")
            .expect("non-ascii case-only rename");
        assert_eq!(
            drv.read_file("ÜBER.txt", 1024)
                .expect("read renamed umlaut"),
            b"umlaut-ok"
        );

        // 255-char UTF-16 name requires 19 slots (608 B > one 512 B cluster of 16 slots).
        drv.mkdir("deep").expect("mkdir deep");
        let name255 = "x".repeat(255);
        let full = std::format!("deep/{name255}");
        let body: Vec<u8> = (0..1300usize).map(|i| (i & 0xFF) as u8).collect();
        drv.write_file(&full, &body).expect("write 255-char file");
        assert_eq!(drv.read_file(&full, 4096).expect("read 255-char"), body);
        let renamed = std::format!("deep/{}", "y".repeat(255));
        drv.rename(&full, &renamed).expect("rename 255-char");
        assert_eq!(drv.read_file(&renamed, 4096).expect("read renamed"), body);
        assert_fsck_clean("c512", &drv.block_device().data);

        // Exercise NoFatChain multi-cluster file + sparse ValidDataLength tail zeroing.
        let entry = drv.stat(&renamed).expect("stat renamed");
        let dir_cl = drv.stat("deep").expect("stat deep").first_cluster;
        let dir_chain = drv.collect_cluster_chain(dir_cl, 0, 0).expect("deep chain");
        let set_len = (1 + entry.secondary_count as usize) * DIR_ENTRY_BYTES;
        let mut set_buf = vec![0u8; set_len];
        drv.read_dir_bytes(&dir_chain, entry.entry_byte_offset, &mut set_buf)
            .expect("read entry set");
        assert_eq!(set_buf[DIR_ENTRY_BYTES], ENTRY_TYPE_STREAM);
        // Set ValidDataLength = 600 < DataLength = 1300 and set NoFatChain on contiguous clusters.
        let file_chain = drv
            .collect_cluster_chain(entry.first_cluster, entry.stream_flags, entry.size)
            .expect("file chain");
        if file_chain.windows(2).all(|w| w[1] == w[0] + 1) {
            set_buf[DIR_ENTRY_BYTES + 1] |= STREAM_FLAG_NO_FAT_CHAIN;
            write_u64_le(&mut set_buf, DIR_ENTRY_BYTES + 8, 600);
            let csum = compute_entry_set_checksum(&set_buf);
            write_u16_le(&mut set_buf, 2, csum);
            drv.write_dir_bytes(&dir_chain, entry.entry_byte_offset, &set_buf)
                .expect("patch stream");
            let sparse = drv.read_file(&renamed, 4096).expect("read sparse");
            assert_eq!(sparse.len(), 1300);
            assert_eq!(&sparse[..600], &body[..600]);
            assert!(sparse[600..].iter().all(|&b| b == 0));
        }

        // Corrupt NoFatChain DataLength = u64::MAX must fail with ERR_IO, not OOM panic.
        assert_eq!(
            drv.collect_cluster_chain(FIRST_DATA_CLUSTER, STREAM_FLAG_NO_FAT_CHAIN, u64::MAX),
            Err(ERR_IO)
        );

        // 2-cycle in FAT must fail fast with ERR_IO via Brent cycle detection.
        let c_a = FIRST_DATA_CLUSTER + 10;
        let c_b = FIRST_DATA_CLUSTER + 11;
        drv.write_fat_entry(c_a, c_b).expect("link a->b");
        drv.write_fat_entry(c_b, c_a).expect("link b->a");
        assert_eq!(drv.collect_cluster_chain(c_a, 0, 0), Err(ERR_IO));

        // Corrupt bitmap_len = u64::MAX must fail mount with ERR_IO, not OOM panic.
        let mut corrupt = raw;
        let g = drv.geometry().clone();
        let root_off = (g.heap_offset_sectors as usize
            + (g.root_cluster - FIRST_DATA_CLUSTER) as usize * g.sectors_per_cluster)
            * SECTOR_BYTES;
        for off in (root_off..root_off + g.bytes_per_cluster).step_by(DIR_ENTRY_BYTES) {
            if corrupt[off] == ENTRY_TYPE_BITMAP {
                write_u64_le(&mut corrupt, off + 24, u64::MAX);
                break;
            }
        }
        assert_eq!(
            ExfatDriver::mount(MemBlockDevice {
                data: corrupt,
                flushes: 0,
            })
            .err(),
            Some(ERR_IO)
        );

        // Truncated FAT length in boot sector must fail mount with ERR_EINVAL.
        let mut bad_fat = drv.block_device().data.clone();
        write_u32_le(&mut bad_fat, 84, 1);
        assert_eq!(
            ExfatDriver::mount(MemBlockDevice {
                data: bad_fat,
                flushes: 0,
            })
            .err(),
            Some(ERR_EINVAL)
        );
    }
}
