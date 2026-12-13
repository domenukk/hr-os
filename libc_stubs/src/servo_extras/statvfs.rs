//! 64-bit Linux `statvfs64` / `statvfs` / `fstatvfs64` / `fstatvfs` C-ABI implementations
//! backed by the Ring-3 ExFAT microkernel driver (`crate::exfat_drv::el0_exfat_volume_info`).

/// 64-bit Linux `struct statvfs64` ABI (`112` bytes on `x86_64` and `aarch64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxStatvfs64 {
    pub f_bsize: u64,
    pub f_frsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_favail: u64,
    pub f_fsid: u64,
    pub f_flag: u64,
    pub f_namemax: u64,
    pub __f_spare: [i32; 6],
}

const STATVFS_DEFAULT_BLOCK_SIZE: u64 = 4096;
const STATVFS_EXFAT_NAMEMAX: u64 = 255;

unsafe fn fill_exfat_statvfs64(buf: *mut LinuxStatvfs64) -> i32 {
    if buf.is_null() {
        *crate::__errno_location() = crate::errno_impl::EFAULT;
        return -1;
    }
    match crate::exfat_drv::el0_exfat_volume_info() {
        Ok(vol) => {
            let bpc = (vol.bytes_per_cluster as u64).max(STATVFS_DEFAULT_BLOCK_SIZE);
            let total = u64::from(vol.total_clusters);
            let free = u64::from(vol.free_clusters);
            let st = LinuxStatvfs64 {
                f_bsize: bpc,
                f_frsize: bpc,
                f_blocks: total,
                f_bfree: free,
                f_bavail: free,
                f_files: total,
                f_ffree: free,
                f_favail: free,
                f_fsid: u64::from(vol.serial),
                f_flag: 0,
                f_namemax: STATVFS_EXFAT_NAMEMAX,
                __f_spare: [0; 6],
            };
            core::ptr::write_unaligned(buf, st);
            0
        }
        Err(rc) => {
            let errno_code = if rc < 0 {
                (-rc) as i32
            } else {
                crate::errno_impl::ENOSYS
            };
            *crate::__errno_location() = errno_code;
            -1
        }
    }
}

/// # Safety
/// `path` and `buf` must reference valid C-ABI memory when non-null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn statvfs64(path: *const u8, buf: *mut LinuxStatvfs64) -> i32 {
    if path.is_null() {
        *crate::__errno_location() = crate::errno_impl::EFAULT;
        return -1;
    }
    fill_exfat_statvfs64(buf)
}

/// # Safety
/// `path` and `buf` must reference valid C-ABI memory when non-null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn statvfs(path: *const u8, buf: *mut LinuxStatvfs64) -> i32 {
    statvfs64(path, buf)
}

/// # Safety
/// `buf` must reference valid writable C-ABI memory when non-null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fstatvfs64(fd: i32, buf: *mut LinuxStatvfs64) -> i32 {
    if fd < 0 {
        *crate::__errno_location() = crate::errno_impl::EBADF;
        return -1;
    }
    fill_exfat_statvfs64(buf)
}

/// # Safety
/// `buf` must reference valid writable C-ABI memory when non-null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fstatvfs(fd: i32, buf: *mut LinuxStatvfs64) -> i32 {
    fstatvfs64(fd, buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statvfs64_struct_layout_and_null_badfd_guards() {
        assert_eq!(core::mem::size_of::<LinuxStatvfs64>(), 112);
        let mut st = LinuxStatvfs64::default();
        // SAFETY: Testing explicit null pointer and negative fd error handling.
        unsafe {
            assert_eq!(statvfs64(core::ptr::null(), &raw mut st), -1);
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            assert_eq!(
                statvfs64(c"/mnt/exfat".as_ptr().cast(), core::ptr::null_mut()),
                -1
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            assert_eq!(fstatvfs64(-1, &raw mut st), -1);
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EBADF);
        }
    }
}
