//! Zero-Copy Virtual Memory Object (VMO) & Page Loaning Subsystem (MK-06 & M2).

pub use libhr_common::vmo::{
    VMO_FLAG_LOANED, VMO_FLAG_PINNED, VMO_FLAG_READ, VMO_FLAG_SHARED, VMO_FLAG_WRITABLE,
    VMO_LOAN_STRIDE, VMO_LOAN_VADDR_BASE,
};

use crate::syscall::{
    syscall1, syscall2, syscall3, SYS_VMO_CREATE, SYS_VMO_LOAN, SYS_VMO_MAP, SYS_VMO_RECLAIM,
    SYS_VMO_TRANSFER, SYS_VMO_UNMAP,
};

/// Strongly-typed Virtual Memory Object handle.
#[derive(Debug, PartialEq, Eq)]
pub struct Vmo {
    id: u32,
    size: usize,
    flags: u32,
    mapped_vaddr: Option<usize>,
}

impl Vmo {
    /// Create a new kernel-backed VMO with given byte size and flags.
    pub fn create(size_bytes: usize, flags: u32) -> Result<Self, i64> {
        let res = unsafe { syscall2(SYS_VMO_CREATE, size_bytes as i64, flags as i64) };
        if res <= 0 {
            Err(res)
        } else {
            Ok(Self {
                id: res as u32,
                size: size_bytes,
                flags,
                mapped_vaddr: None,
            })
        }
    }

    /// Construct a Vmo from an existing handle.
    pub const fn from_raw(id: u32, size: usize, flags: u32) -> Self {
        Self {
            id,
            size,
            flags,
            mapped_vaddr: None,
        }
    }

    /// Return the VMO handle ID.
    #[inline]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Return the size in bytes.
    #[inline]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Return the VMO flags.
    #[inline]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// Map the VMO into the calling process address space at `target_vaddr`.
    pub fn map(&mut self, target_vaddr: usize, map_flags: u32) -> Result<*mut u8, i64> {
        let res = unsafe {
            syscall3(
                SYS_VMO_MAP,
                self.id as i64,
                target_vaddr as i64,
                map_flags as i64,
            )
        };
        if res < 0 {
            Err(res)
        } else {
            self.mapped_vaddr = Some(target_vaddr);
            Ok(target_vaddr as *mut u8)
        }
    }

    /// Unmap this VMO from the calling process address space.
    pub fn unmap(&mut self) -> Result<(), i64> {
        if let Some(vaddr) = self.mapped_vaddr.take() {
            let res = unsafe { syscall2(SYS_VMO_UNMAP, vaddr as i64, self.size as i64) };
            if res < 0 {
                Err(res)
            } else {
                Ok(())
            }
        } else {
            Ok(())
        }
    }

    /// Temporarily loan this VMO to a receiver process with given permissions.
    ///
    /// This unmaps the pages from the lender's PML4 and maps them into the receiver's PML4.
    /// Returns an RAII `VmoLoanGuard` that automatically reclaims the pages upon drop.
    pub fn loan(&self, receiver_pid: u32, perms: u32) -> Result<VmoLoanGuard, i64> {
        let res = unsafe {
            syscall3(
                SYS_VMO_LOAN,
                self.id as i64,
                receiver_pid as i64,
                perms as i64,
            )
        };
        if res <= 0 {
            Err(res)
        } else {
            Ok(VmoLoanGuard {
                loan_id: res as u32,
                vmo_id: self.id,
                active: true,
            })
        }
    }

    /// Permanently transfer ownership of this VMO to `target_pid` at `receiver_vaddr`.
    pub fn transfer(mut self, target_pid: u32, receiver_vaddr: usize) -> Result<(), i64> {
        self.mapped_vaddr = None;
        let res = unsafe {
            syscall3(
                SYS_VMO_TRANSFER,
                self.id as i64,
                target_pid as i64,
                receiver_vaddr as i64,
            )
        };
        if res < 0 {
            Err(res)
        } else {
            Ok(())
        }
    }
}

impl Drop for Vmo {
    fn drop(&mut self) {
        if let Err(err) = self.unmap() {
            unsafe {
                crate::console::hr_user_print(
                    c"[libhr_user] Vmo::drop unmap failed: ".as_ptr().cast(),
                );
                crate::console::hr_user_print_num(err);
                crate::console::hr_user_print(c"\n".as_ptr().cast());
            }
        }
    }
}

/// RAII Guard managing a temporary VMO loan.
///
/// Automatically calls `sys_vmo_reclaim` when dropped if not explicitly reclaimed.
#[derive(Debug)]
pub struct VmoLoanGuard {
    loan_id: u32,
    vmo_id: u32,
    active: bool,
}

impl VmoLoanGuard {
    /// Return the active loan identifier.
    #[inline]
    pub const fn loan_id(&self) -> u32 {
        self.loan_id
    }

    /// Return the loaned VMO identifier.
    #[inline]
    pub const fn vmo_id(&self) -> u32 {
        self.vmo_id
    }

    /// Explicitly reclaim the loaned pages back to the lender, disarming the RAII drop.
    pub fn reclaim(mut self) -> Result<(), i64> {
        if self.active {
            self.active = false;
            let res = unsafe { syscall1(SYS_VMO_RECLAIM, self.loan_id as i64) };
            if res < 0 {
                return Err(res);
            }
        }
        Ok(())
    }
}

impl Drop for VmoLoanGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let res = unsafe { syscall1(SYS_VMO_RECLAIM, self.loan_id as i64) };
            if res < 0 {
                unsafe {
                    crate::console::hr_user_print(
                        c"[libhr_user] VmoLoanGuard::drop reclaim failed: "
                            .as_ptr()
                            .cast(),
                    );
                    crate::console::hr_user_print_num(res);
                    crate::console::hr_user_print(c"\n".as_ptr().cast());
                }
            }
        }
    }
}

// ── Raw C FFI Exports ─────────────────────────────────────────────────────────

/// Create VMO.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_VMO_CREATE` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_vmo_create(size: i64, flags: i64) -> i64 {
    syscall2(SYS_VMO_CREATE, size, flags)
}

/// Map VMO to virtual address.
///
/// # Safety
/// `target_vaddr` must not overlap live mappings in the caller's address space.
#[no_mangle]
pub unsafe extern "C" fn hr_user_vmo_map(vmo_id: i64, target_vaddr: i64, flags: i64) -> i64 {
    syscall3(SYS_VMO_MAP, vmo_id, target_vaddr, flags)
}

/// Unmap VMO from virtual address.
///
/// # Safety
/// The range `[target_vaddr, target_vaddr + size)` must be an active VMO mapping with no live references.
#[no_mangle]
pub unsafe extern "C" fn hr_user_vmo_unmap(target_vaddr: i64, size: i64) -> i64 {
    syscall2(SYS_VMO_UNMAP, target_vaddr, size)
}

/// Permanently transfer VMO to target PID.
///
/// # Safety
/// Caller relinquishes ownership of `vmo_id` and must not dereference its former mapping afterwards.
#[no_mangle]
pub unsafe extern "C" fn hr_user_vmo_transfer(
    vmo_id: i64,
    target_pid: i64,
    target_vaddr: i64,
) -> i64 {
    syscall3(SYS_VMO_TRANSFER, vmo_id, target_pid, target_vaddr)
}

/// Loan VMO to receiver PID.
///
/// # Safety
/// Caller must not access loaned pages until `SYS_VMO_RECLAIM` completes.
#[no_mangle]
pub unsafe extern "C" fn hr_user_vmo_loan(vmo_id: i64, receiver_pid: i64, perms: i64) -> i64 {
    syscall3(SYS_VMO_LOAN, vmo_id, receiver_pid, perms)
}

/// Reclaim loaned VMO by loan ID.
///
/// # Safety
/// `loan_id` must be an active loan previously returned by [`hr_user_vmo_loan`].
#[no_mangle]
pub unsafe extern "C" fn hr_user_vmo_reclaim(loan_id: i64) -> i64 {
    syscall1(SYS_VMO_RECLAIM, loan_id)
}
